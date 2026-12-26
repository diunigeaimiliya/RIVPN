import select
import socket
import unittest
from unittest.mock import ANY, patch

import proxy


class ProxyTests(unittest.TestCase):
    def connect(self):
        server = proxy.start_proxy("127.0.0.1", 0, "tun-test")
        self.addCleanup(server.close)
        self.gateway = server
        client = socket.create_connection(server.server_address, timeout=2)
        self.addCleanup(client.close)
        return client

    def test_listener_must_be_private(self):
        with self.assertRaises(ValueError):
            proxy.start_proxy("0.0.0.0", 0, "tun-test")

    @patch.object(proxy, "MAX_CLIENTS", 1)
    def test_full_proxy_admits_only_its_own_health_probe(self):
        client = self.connect()
        client.sendall(b"\x05\x01\0")
        self.assertEqual(proxy._recv_exact(client, 2), b"\x05\0")
        address = self.gateway.server_address
        with socket.create_connection(address, timeout=2) as extra:
            self.assertEqual(extra.recv(1), b"")

        # Keep the real CONNECT exchange local. Fail the primary endpoint first
        # to exercise both reservation cleanup and the fallback connection.
        upstream, server = socket.socketpair()
        with (
            server, upstream,
            patch("proxy._connect", side_effect=[OSError("unavailable"), upstream]) as connect,
            patch("proxy._tls_context") as tls,
        ):
            def wrap(sock, **kwargs):
                body = b'{"ip":"1.1.1.1","country":"JP"}'
                server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                return sock

            tls.return_value.wrap_socket.side_effect = wrap
            result = proxy.probe_exit(*address, timeout=2)
            self.assertEqual(result["proxy_ip"], "1.1.1.1")
            self.assertEqual(connect.call_count, 2)
            self.assertEqual(tls.return_value.wrap_socket.call_args.kwargs["server_hostname"], "api.country.is")
        self.assertFalse(proxy._probe_sources)

    @patch.object(socket, "SO_BINDTODEVICE", 25, create=True)
    @patch.object(socket, "if_nametoindex", return_value=7)
    @patch.object(socket, "socket")
    def test_refuse_internal_targets_and_never_connect_unbound(self, factory, _index):
        session = proxy._Session(None, "tun-test")
        for address in ("127.0.0.1", "169.254.169.254", "10.10.1.1", "100.64.1.1", "224.1.1.1"):
            with self.assertRaises(ValueError):
                proxy._connect(address, 80, session)
        factory.assert_not_called()
        upstream = factory.return_value
        upstream.setsockopt.side_effect = PermissionError()
        with self.assertRaises(PermissionError):
            proxy._connect("1.1.1.1", 443, session)
        upstream.setsockopt.assert_called_once_with(socket.SOL_SOCKET, 25, b"tun-test\0")
        upstream.connect.assert_not_called()
        upstream.close.assert_called_once()

    @patch.object(socket, "SO_BINDTODEVICE", 25, create=True)
    @patch.object(socket, "if_nametoindex", return_value=7)
    def test_device_reuse_during_dns_cannot_rebind_old_session(self, _index):
        client = self.connect()
        client.sendall(b"\x05\x01\0")
        self.assertEqual(proxy._recv_exact(client, 2), b"\x05\0")
        session = next(iter(self.gateway.clients.values()))

        def delayed_dns(*args):
            self.gateway.device = None
            self.gateway.device = "tun-test"
            return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("1.1.1.1", 443))]

        with patch.object(socket, "getaddrinfo", side_effect=delayed_dns), patch.object(socket, "socket") as factory:
            with self.assertRaises(ConnectionAbortedError):
                proxy._connect("example.org", 443, session)
            factory.return_value.connect.assert_not_called()
        self.assertEqual(client.recv(1), b"")

    def test_device_switch_closes_both_ends_of_half_closed_connection(self):
        client = self.connect()
        upstream, server = socket.socketpair()

        def connect(host, port, session):
            session.upstream = upstream
            return upstream

        with server, patch("proxy._connect", side_effect=connect):
            server.settimeout(2)
            client.sendall(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n")
            client.shutdown(socket.SHUT_WR)
            response = b"HTTP/1.1 200 Connection Established\r\n\r\n"
            self.assertEqual(proxy._recv_exact(client, len(response)), response)
            self.assertEqual(server.recv(1), b"")
            self.gateway.device = "tun-new"
            self.assertEqual(client.recv(1), b"")
            self.assertEqual(upstream.fileno(), -1)

    def test_socks_rejects_unsupported_auth(self):
        client = self.connect()
        client.sendall(b"\x05\x01\x02")
        self.assertEqual(proxy._recv_exact(client, 2), b"\x05\xff")

    @patch("proxy._connect", side_effect=OSError("Tunnel unavailable"))
    def test_socks_reports_connect_failure(self, connect):
        client = self.connect()
        client.sendall(b"\x05\x01\x00")
        self.assertEqual(proxy._recv_exact(client, 2), b"\x05\x00")
        client.sendall(b"\x05\x01\x00\x03\x0bexample.org\x01\xbb")
        self.assertEqual(proxy._recv_exact(client, 10)[:2], b"\x05\x05")
        connect.assert_called_once_with("example.org", 443, ANY)

    def test_invalid_socks_domain_returns_protocol_error(self):
        client = self.connect()
        client.sendall(b"\x05\x01\0\x05\x01\0\x03\x01\xff")
        self.assertEqual(proxy._recv_exact(client, 2), b"\x05\0")
        self.assertEqual(proxy._recv_exact(client, 10)[:2], b"\x05\x08")

    def test_partial_handshake_does_not_restart_deadline(self):
        client, peer = socket.socketpair()
        with client, peer, patch("proxy.time.monotonic", side_effect=[100, 101, 116]):
            session = proxy._Session(client, "tun-test")
            peer.sendall(b"x")
            with self.assertRaises(TimeoutError):
                session.read(2)

    def test_udp_checks_datagram_and_public_target(self):
        packet = b"\0\0\0\x01\x01\x01\x01\x01\0\x35dns"
        self.assertEqual(proxy._udp_target(proxy._udp_header(packet)), ("1.1.1.1", 53))
        with self.assertRaises(ValueError):
            proxy._udp_header(b"\0\0\x01" + packet[3:])
        with self.assertRaises(ValueError):
            proxy._udp_target(b"\0\0\0\x01\x7f\0\0\x01\0\x35")
        with patch.object(socket, "gethostbyname", return_value="10.0.0.1"), self.assertRaises(ValueError):
            proxy._udp_target(b"\0\0\0\x03\x0bexample.org\x01\xbb")

    def udp_request(self):
        self.control = self.connect()
        self.control.sendall(b"\x05\x01\0\x05\x03\0\x01" + bytes(6))
        self.assertEqual(proxy._recv_exact(self.control, 2), b"\x05\0")
        return proxy._recv_exact(self.control, 10)

    def udp_endpoint(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(2)
        return sock

    @patch.object(proxy._Session, "bind", side_effect=OSError("Missing device"))
    def test_udp_refuses_missing_tunnel(self, _bind):
        self.assertEqual(self.udp_request()[:2], b"\x05\x01")

    @patch.object(proxy, "IDLE_TIMEOUT", 0.05)
    @patch.object(proxy._Session, "bind", return_value=7)
    def test_udp_idle_expiry_closes_control_without_an_extra_reply(self, _bind):
        self.assertEqual(self.udp_request()[:2], b"\x05\0")
        self.assertEqual(self.control.recv(1), b"")

    @patch.object(socket, "if_nametoindex", return_value=7)
    @patch.object(proxy._Session, "bind", return_value=7)
    @patch("proxy._udp_target")
    def test_disconnect_during_dns_drops_pending_udp_packet(self, target, _bind, _index):
        sender, remote = self.udp_endpoint(), self.udp_endpoint()
        response = self.udp_request()
        relay = socket.inet_ntoa(response[4:8]), int.from_bytes(response[8:], "big")
        control = next(iter(self.gateway.clients))

        def delayed_lookup(header):
            self.control.shutdown(socket.SHUT_WR)
            select.select([control], [], [], 1)
            return remote.getsockname()

        target.side_effect = delayed_lookup
        sender.sendto(b"\0\0\0\x03\x0bexample.org\0\x35dns", relay)
        self.assertEqual(self.control.recv(1), b"")
        target.assert_called_once()
        self.assertFalse(select.select([remote], [], [], 0.05)[0])

    @patch.object(socket, "if_nametoindex", return_value=7)
    @patch.object(proxy._Session, "bind", return_value=7)
    @patch("proxy._udp_target")
    def test_udp_associate_pins_client_and_filters_unrequested_sources(self, target, bind, index):
        sender, remote, other = self.udp_endpoint(), self.udp_endpoint(), self.udp_endpoint()
        target.return_value = remote.getsockname()
        response = self.udp_request()
        self.assertEqual(response[:4], b"\x05\0\0\x01")
        bind.assert_called_once()
        relay = socket.inet_ntoa(response[4:8]), int.from_bytes(response[8:], "big")
        header = b"\0\0\0\x01\x01\x01\x01\x01\0\x35"
        other.sendto(b"\0\0\x01fragment", relay)
        sender.sendto(header + b"first", relay)
        payload, address = remote.recvfrom(1024)
        self.assertEqual(payload, b"first")
        other.sendto(b"wrong sender", address)
        remote.sendto(b"response", address)
        self.assertEqual(sender.recv(1024), header + b"response")
        other.sendto(header + b"wrong client", relay)
        sender.sendto(header + b"second", relay)
        self.assertEqual(remote.recv(1024), b"second")
        self.gateway.device = None
        self.assertEqual(self.control.recv(1), b"")

    @patch("proxy._connect")
    def test_connect_preserves_pipelined_bytes_and_half_close(self, connect):
        client = self.connect()
        upstream, server = socket.socketpair()
        connect.return_value = upstream
        with server:
            server.settimeout(2)
            client.sendall(b"CONNECT example.org:443 HTTP/1.1\r\n\r\nhello")
            client.shutdown(socket.SHUT_WR)
            response = b"HTTP/1.1 200 Connection Established\r\n\r\n"
            self.assertEqual(proxy._recv_exact(client, len(response)), response)
            self.assertEqual(proxy._recv_exact(server, 5), b"hello")
            self.assertEqual(server.recv(1), b"")
            server.sendall(b"world")
            self.assertEqual(proxy._recv_exact(client, 5), b"world")

    @patch("proxy._connect")
    def test_http_strips_proxy_credentials_and_forwards_body(self, connect):
        client = self.connect()
        upstream, server = socket.socketpair()
        connect.return_value = upstream
        with server:
            server.settimeout(2)
            client.sendall(
                b"POST http://example.org/a?q=1 HTTP/1.1\r\nHost: other\r\n"
                b"Proxy-Authorization: Basic test\r\nContent-Length: 3\r\n\r\nabc"
            )
            expected = (
                b"POST /a?q=1 HTTP/1.1\r\nHost: example.org\r\n"
                b"Content-Length: 3\r\nConnection: close\r\n\r\nabc"
            )
            self.assertEqual(proxy._recv_exact(server, len(expected)), expected)
            connect.assert_called_once_with("example.org", 80, ANY)

    @patch("proxy.http.client.HTTPSConnection")
    def test_probe_retries_invalid_results_through_proxy(self, https):
        connection = https.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.read.side_effect = [
            b"ip=192.168.1.1\nloc=SG\n",
            b'{"ip":"1.1.1.1","country":"JP"}',
        ]
        result = proxy.probe_exit("127.0.0.1", 7928)
        self.assertEqual(result["proxy_ip"], "1.1.1.1")
        self.assertEqual(result["exit_country"], "JP")
        self.assertGreater(result["proxy_latency_ms"], 0)
        self.assertEqual(https.call_count, 2)
        for call in https.call_args_list:
            self.assertEqual(call.args, ("127.0.0.1", 7928))
            self.assertTrue(call.kwargs["context"].check_hostname)
        connection.set_tunnel.assert_called_with("api.country.is", port=443)


if __name__ == "__main__":
    unittest.main()
