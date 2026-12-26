"""Loopback HTTP and SOCKS5 proxy for a single IPv4 VPNGate tunnel."""
from __future__ import annotations

import http.client
import ipaddress
import json
import select
import socket
import socketserver
import ssl
import threading
import time
from contextlib import contextmanager, suppress
from functools import lru_cache
from urllib.parse import urlsplit, urlunsplit

MAX_CLIENTS = 96
PROBE_SLOTS = 2
MAX_HEADER = 65536
HANDSHAKE_TIMEOUT = 15
IDLE_TIMEOUT = 180
UDP_PEERS = 64
_probe_sources: set[tuple[int, tuple[str, int]]] = set()
_probe_lock = threading.Lock()


def _public_ip(value: str) -> str:
    address = ipaddress.IPv4Address(value)
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("Expected a public IPv4 address")
    return str(address)


def _remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("Proxy request timed out")
    return seconds


class _Session:
    """Keep the original tunnel and both socket ends until this request finishes."""

    def __init__(self, client: socket.socket, device: str):
        self.client = client
        self.device = device
        self.upstream: socket.socket | None = None
        self.deadline = time.monotonic() + HANDSHAKE_TIMEOUT
        self.lock = threading.Lock()
        self.closed = False

    def read(self, size: int) -> bytes:
        return _recv_exact(self.client, size, self.deadline)

    def bind(self, sock: socket.socket) -> int:
        # DNS can finish after a switch, even after the same TUN name is reused.
        with self.lock:
            if self.closed:
                raise ConnectionAbortedError("Tunnel changed")
            if not hasattr(socket, "SO_BINDTODEVICE"):
                raise OSError("Tunnel binding requires Linux SO_BINDTODEVICE")
            index = socket.if_nametoindex(self.device)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.device.encode() + b"\0")
            self.upstream = sock
            return index

    def stop(self) -> None:
        with self.lock:
            self.closed = True
            for sock in (self.client, self.upstream):
                if sock is not None:
                    with suppress(OSError):
                        sock.shutdown(socket.SHUT_RDWR)
            # shutdown alone may do nothing on an unconnected UDP/TCP socket.
            if self.upstream is not None:
                with suppress(OSError):
                    self.upstream.close()


def _connect(host: str, port: int, session: _Session) -> socket.socket:
    if not host or not 1 <= port <= 65535:
        raise ValueError("Invalid target")
    index = socket.if_nametoindex(session.device)
    deadline = time.monotonic() + 10
    addresses = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    # Validate the numeric endpoint we actually dial, including DNS results.
    endpoints = dict.fromkeys(_public_ip(item[4][0]) for item in addresses)
    error = OSError("No reachable IPv4 address")
    for ip in endpoints:
        remaining = _remaining(deadline)
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if session.bind(upstream) != index:
                raise ConnectionAbortedError("Tunnel changed")
            upstream.settimeout(min(remaining, 5))
            upstream.connect((ip, port))
            upstream.settimeout(15)
            return upstream
        except OSError as exc:
            upstream.close()
            if session.closed or isinstance(exc, ConnectionAbortedError):
                raise
            error = exc
    raise error


def _recv_exact(sock: socket.socket, size: int, deadline: float | None = None) -> bytes:
    data = b""
    while len(data) < size:
        if deadline is not None:
            sock.settimeout(_remaining(deadline))
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Client disconnected")
        data += chunk
    return data


def _relay(client: socket.socket, upstream: socket.socket) -> None:
    client.settimeout(15)
    peers = {client: upstream, upstream: client}
    while peers:
        ready, _, _ = select.select(list(peers), [], [], IDLE_TIMEOUT)
        if not ready:
            return
        for source in ready:
            data = source.recv(65536)
            if data:
                peers[source].sendall(data)
                # Do not keep the last 64 KiB live while an idle tunnel waits.
                del data
            else:
                # Preserve the response when a client half-closes its request.
                peers.pop(source).shutdown(socket.SHUT_WR)


def _socks_reply(client: socket.socket, code: int, host: str = "0.0.0.0", port: int = 0) -> None:
    client.sendall(bytes((5, code, 0, 1)) + socket.inet_aton(host) + port.to_bytes(2, "big"))


def _udp_header(packet: bytes) -> bytes:
    # RFC 1928, RSV = 0 and FRAG = 0. No IPv6 or fragment reassembly.
    if packet.startswith(b"\0\0\0\x01"):
        size = 10
    elif packet.startswith(b"\0\0\0\x03") and len(packet) >= 5 and packet[4]:
        size = 7 + packet[4]
    else:
        raise ValueError("Invalid UDP header")
    if len(packet) < size:
        raise ValueError("Truncated UDP header")
    return packet[:size]


def _udp_target(header: bytes) -> tuple[str, int]:
    port = int.from_bytes(header[-2:], "big")
    if not port:
        raise ValueError("Invalid UDP port")
    if header[3] == 1:
        ip = socket.inet_ntoa(header[4:8])
    else:
        ip = socket.gethostbyname(header[5:-2].decode("ascii"))
    return _public_ip(ip), port


def _udp_associate(session: _Session, host: str, port: int) -> None:
    client = session.client
    peer = client.getpeername()[0]
    if not ipaddress.IPv4Address(peer).is_loopback or host not in ("0.0.0.0", peer):
        _socks_reply(client, 2)
        return
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as local,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream,
    ):
        try:
            index = session.bind(upstream)
            local.bind((client.getsockname()[0], 0))
            local.setblocking(False)
            upstream.setblocking(False)
        except OSError:
            _socks_reply(client, 1)
            return
        _socks_reply(client, 0, *local.getsockname())
        requested: dict[tuple[str, int], bytes] = {}
        deadline = time.monotonic() + IDLE_TIMEOUT

        @lru_cache(maxsize=UDP_PEERS)
        def resolve(header: bytes) -> tuple[str, int] | None:
            target = _udp_target(header)
            # A blocking DNS lookup may outlive the controlling TCP session.
            if time.monotonic() >= deadline or select.select([client], [], [], 0)[0]:
                return None
            return target

        while not session.closed:
            ready, _, _ = select.select([client, local, upstream], [], [], _remaining(deadline))
            if not ready or client in ready:
                return
            if local in ready:
                try:
                    packet, source = local.recvfrom(65535)
                    if source[0] != peer or (port and source[1] != port):
                        continue
                    header = _udp_header(packet)
                    target = resolve(header)
                except (ValueError, OSError):
                    continue
                # Hysteria uses 0.0.0.0:0. Pin its first valid UDP sender for
                # the life of this TCP connection, never across TUN changes.
                port = source[1]
                if target is None or session.closed or socket.if_nametoindex(session.device) != index:
                    return
                try:
                    upstream.sendto(packet[len(header):], target)
                except OSError:
                    # A dropped or oversized datagram must not kill the association.
                    continue
                finally:
                    del packet
                requested.pop(target, None)
                if len(requested) >= UDP_PEERS:
                    requested.pop(next(iter(requested)))
                requested[target] = header
                deadline = time.monotonic() + IDLE_TIMEOUT
            if upstream in ready:
                with suppress(OSError):
                    data, source = upstream.recvfrom(65535)
                    if source in requested and len(requested[source]) + len(data) <= 65507:
                        local.sendto(requested[source] + data, (peer, port))
                        deadline = time.monotonic() + IDLE_TIMEOUT
                    del data


def _socks(session: _Session) -> None:
    client = session.client
    methods = session.read(session.read(1)[0])
    if 0 not in methods:
        client.sendall(b"\x05\xff")
        return
    client.sendall(b"\x05\x00")
    version, command, reserved, address_type = session.read(4)
    if version != 5 or reserved or command not in (1, 3):
        _socks_reply(client, 7)
        return
    if address_type == 1:
        host = socket.inet_ntoa(session.read(4))
    elif address_type == 3:
        try:
            host = session.read(session.read(1)[0]).decode("ascii")
        except UnicodeDecodeError:
            _socks_reply(client, 8)
            return
    else:
        _socks_reply(client, 8)
        return
    port = int.from_bytes(session.read(2), "big")
    if command == 3:
        _udp_associate(session, host, port)
        return
    try:
        upstream = _connect(host, port, session)
    except ValueError:
        _socks_reply(client, 2)
        return
    except OSError:
        _socks_reply(client, 5)
        return
    with upstream:
        _socks_reply(client, 0)
        _relay(client, upstream)


def _read_request(session: _Session, first: bytes) -> tuple[str, int, bytes, bool]:
    data = bytearray(first)
    while b"\r\n\r\n" not in data:
        session.client.settimeout(_remaining(session.deadline))
        chunk = session.client.recv(min(4096, MAX_HEADER - len(data)))
        if not chunk:
            raise ValueError("Invalid or oversized headers")
        data.extend(chunk)
    header, rest = bytes(data).split(b"\r\n\r\n", 1)
    lines = header.decode("iso-8859-1").split("\r\n")
    method, target, version = lines[0].split(" ")
    if version not in ("HTTP/1.0", "HTTP/1.1"):
        raise ValueError("Unsupported HTTP version")
    tunnel = method.upper() == "CONNECT"
    url = urlsplit("//" + target if tunnel else target)
    if not url.hostname or url.username is not None or url.port == 0:
        raise ValueError("Invalid destination")
    if tunnel:
        return url.hostname, url.port or 443, rest, True
    if url.scheme != "http":
        raise ValueError("Expected an HTTP URL")
    path = urlunsplit(("", "", url.path or "/", url.query, ""))
    request = [f"{method} {path} {version}", f"Host: {url.netloc}"]
    for line in lines[1:]:
        name, sep, _ = line.partition(":")
        if not sep or not name or name.strip() != name:
            raise ValueError("Invalid header")
        if name.lower() not in ("host", "connection", "proxy-connection", "proxy-authorization"):
            request.append(line)
    request.extend(["Connection: close", "", ""])
    return url.hostname, url.port or 80, "\r\n".join(request).encode("iso-8859-1") + rest, False


def _http(session: _Session, first: bytes) -> None:
    client = session.client
    try:
        host, port, payload, tunnel = _read_request(session, first)
        upstream = _connect(host, port, session)
    except ValueError:
        client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        return
    except OSError:
        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        return
    with upstream:
        if tunnel:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if payload:
            upstream.sendall(payload)
        del payload
        _relay(client, upstream)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        session = self.server.clients[self.request]
        with suppress(OSError, ValueError):
            first = session.read(1)
            if first == b"\x05":
                _socks(session)
            else:
                _http(session, first)


class _Proxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, host: str, port: int, device: str | None):
        self.clients: dict[socket.socket, _Session] = {}
        self.lock = threading.Lock()
        self._device = None
        self.device = device
        super().__init__((host, port), _Handler)

    @property
    def device(self) -> str | None:
        return self._device

    @device.setter
    def device(self, value: str | None) -> None:
        if value is not None and (not value or len(value.encode()) > 15 or "\0" in value):
            raise ValueError("Invalid tunnel device")
        with self.lock:
            for session in self.clients.values():
                session.stop()
            self._device = value

    def verify_request(self, request, client_address):
        if not ipaddress.IPv4Address(client_address[0]).is_loopback:
            return False
        with self.lock:
            if not self.device or len(self.clients) >= MAX_CLIENTS + PROBE_SLOTS:
                return False
            if len(self.clients) >= MAX_CLIENTS:
                # Full client capacity must not look like a failed VPN to the supervisor.
                with _probe_lock:
                    if (self.server_address[1], client_address) not in _probe_sources:
                        return False
            self.clients[request] = _Session(request, self.device)
            return True

    def shutdown_request(self, request):
        with self.lock:
            self.clients.pop(request, None)
        super().shutdown_request(request)

    def close(self) -> None:
        self.device = None
        self.shutdown()
        self.server_close()


def start_proxy(host: str, port: int, device: str | None) -> _Proxy:
    if host == "localhost":
        host = "127.0.0.1"
    if not ipaddress.IPv4Address(host).is_loopback:
        raise ValueError("The unauthenticated proxy must listen on loopback")
    server = _Proxy(host, port, device)
    threading.Thread(target=server.serve_forever, args=(0.2,), daemon=True).start()
    return server


@lru_cache(maxsize=1)
def _tls_context() -> ssl.SSLContext:
    return ssl.create_default_context()


@contextmanager
def _probe_connection(host: str, port: int, timeout: float):
    """Reserve this exact client socket before the listener can accept it."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.bind(("127.0.0.1", 0))
        client.settimeout(timeout)
        key = (port, client.getsockname())

        def dial(address, *_):
            client.connect(address)
            return client

        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=_tls_context())
        # http.client still handles CONNECT, SNI and certificate verification.
        connection._create_connection = dial
        with _probe_lock:
            _probe_sources.add(key)
        try:
            yield connection
        finally:
            with _probe_lock:
                _probe_sources.discard(key)
            connection.close()


def _probe(host: str, port: int, site: str, path: str, timeout: float) -> tuple[str, str]:
    with _probe_connection(host, port, timeout) as connection:
        connection.set_tunnel(site, port=443)
        connection.request("GET", path, headers={"Host": site, "Connection": "close"})
        with connection.getresponse() as response:
            if response.status != 200:
                raise OSError(f"{site} replied HTTP {response.status}")
            body = response.read(4096).decode("utf-8")
    if site == "api.country.is":
        fields = json.loads(body)
        if not isinstance(fields, dict):
            raise ValueError("Invalid IP lookup")
        country = fields.get("country")
    else:
        fields = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
        country = fields.get("loc")
    if not isinstance(country, str) or len(country) != 2 or not country.isascii() or not country.isalpha():
        raise ValueError("Missing exit country")
    return _public_ip(str(fields.get("ip"))), country.upper()


def probe_exit(host: str, port: int, timeout: float = 8) -> dict[str, str | int]:
    """Verify a TLS request through the proxy and measure the responding endpoint."""
    deadline = time.monotonic() + timeout
    targets = [("www.cloudflare.com", "/cdn-cgi/trace"), ("api.country.is", "/")]
    error = OSError("Exit probe timed out")
    for index, (site, path) in enumerate(targets):
        started = time.monotonic()
        remaining = deadline - started
        if remaining <= 0:
            break
        try:
            budget = min(remaining, timeout * 0.6) if index == 0 else remaining
            ip, country = _probe(host, port, site, path, budget)
            return {
                "proxy_ip": ip,
                "proxy_latency_ms": max(1, round((time.monotonic() - started) * 1000)),
                "exit_country": country,
            }
        except (OSError, ValueError, http.client.HTTPException) as exc:
            error = OSError(f"Exit probe via {site} failed: {exc}")
    raise error
