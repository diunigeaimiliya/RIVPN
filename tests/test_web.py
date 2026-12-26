import http.client
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import web


class PanelTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "password").write_text("demo\n")
        self.socket_path = str(self.root / "control.sock")
        self.server = web.Panel(0, self.root, self.socket_path)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.headers = {"Content-Type": "application/json", "X-Aimili": "1"}

    def request(self, path, body=None, **headers):
        client = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        try:
            method = "POST" if body is not None else "GET"
            payload = json.dumps(body) if body is not None else None
            client.request(method, path, payload, self.headers | headers)
            response = client.getresponse()
            data = response.read()
            if data and response.headers.get_content_type() == "application/json":
                data = json.loads(data)
            return response.status, data, response.headers
        finally:
            client.close()

    def login(self):
        status, _, headers = self.request("/api/login", {"password": "demo"}, **{
            "X-Forwarded-Proto": "https", "Origin": "https://example.org", "Host": "example.org"
        })
        self.assertEqual(status, 200)
        cookie = headers["Set-Cookie"]
        for field in ("HttpOnly", "SameSite=Strict", "Secure", "Max-Age=604800"):
            self.assertIn(field, cookie)
        self.headers["Cookie"] = cookie.split(";", 1)[0]

    def test_asset_allowlist_and_login_required(self):
        with patch.object(web, "STATIC_DIR", self.root):
            (self.root / "index.html").write_text("front")
            self.assertEqual(self.request("/")[:2], (200, b"front"))
            self.assertEqual(self.request("/password")[0], 404)
            self.assertEqual(self.request("/../password")[0], 404)
            (self.root / "app.js").symlink_to(self.root / "password")
            self.assertEqual(self.request("/app.js")[0], 404)
        self.assertEqual(self.request("/api/status")[0], 401)
        self.assertEqual(self.request("/api/link")[0], 401)
        self.assertEqual(self.request("/api/login", {"password": "demo"}, Origin="null")[0], 403)

    def test_static_revalidation_returns_new_bytes_on_upgrade(self):
        with patch.object(web, "STATIC_DIR", self.root):
            js = self.root / "app.js"
            js.write_text("first")
            status, _, headers = self.request("/app.js")
            self.assertEqual(status, 200)
            self.assertIn("no-cache", headers["Cache-Control"])
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            validators = {"If-None-Match": headers["ETag"]}
            self.assertEqual(self.request("/app.js", **validators)[:2], (304, b""))
            js.write_text("second")
            self.assertEqual(self.request("/app.js", **validators)[:2], (200, b"second"))
            self.assertEqual(self.request("/api/status", **validators)[0], 401)

    def test_health_is_local_only_and_independent_of_exit_status(self):
        self.headers.clear()
        self.assertEqual(self.request("/healthz")[:2], (503, {"ok": False}))
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(self.socket_path)
            listener.listen()
            listener.settimeout(1)
            status, data, headers = self.request("/healthz")
            self.assertEqual((status, data), (200, {"ok": True}))
            self.assertEqual(headers["Cache-Control"], "no-store")
            conn, _ = listener.accept()
            with conn:
                self.assertEqual(conn.recv(1), b"")
            with patch.object(web, "socket_ready") as probe:
                for header in ("X-Forwarded-For", "X-Forwarded-Proto", "Forwarded", "X-Real-IP"):
                    response = self.request("/healthz", **{header: "127.0.0.1"})
                    self.assertEqual(response[:2], (503, {"ok": False}))
                probe.assert_not_called()

    def test_session_rotation_and_expiry(self):
        with patch.object(web, "time") as clock:
            clock.monotonic.return_value = 10
            self.login()
            previous = self.headers["Cookie"]
            self.login()
            self.assertNotEqual(previous, self.headers["Cookie"])
            self.assertEqual(self.request("/api/status", Cookie=previous)[0], 401)
            clock.monotonic.return_value += web.SESSION_TTL
            self.assertEqual(self.request("/api/status")[0], 401)
            self.assertFalse(self.server.sessions.tokens)

    def test_disallow_cross_origin_and_malformed_requests(self):
        body = {"password": "demo"}
        invalid = (
            ({"Sec-Fetch-Site": "cross-site"}, 403),
            ({"X-Aimili": ""}, 403),
            ({"Transfer-Encoding": "chunked"}, 400),
            ({"Content-Type": "text/plain"}, 415),
            ({"Content-Encoding": "gzip"}, 415),
            ({"Content-Length": "+20"}, 400),
            ({"Content-Length": "4097"}, 413),
        )
        for headers, code in invalid:
            with self.subTest(headers=headers):
                status, data, response = self.request("/api/login", body, **headers)
                self.assertEqual(status, code)
                self.assertNotIn("Set-Cookie", response)
                self.assertNotIn("demo", str(data))
        self.assertFalse(self.server.sessions.tokens)

    def test_session_protects_hy2_link_and_logout_revokes_it(self):
        self.login()
        path = self.root / "hy2.txt"
        path.write_text("https://example.org/")
        self.assertEqual(self.request("/api/link")[0], 503)
        link = "hysteria2://example@example.org:443/"
        path.write_text(link + "\n")
        status, data, headers = self.request("/api/link")
        self.assertEqual((status, data), (200, {"link": link}))
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertEqual(self.request("/api/logout", {})[0], 200)
        self.assertEqual(self.request("/api/link")[0], 401)

    def test_forwarded_login_limit_uses_last_address(self):
        with patch.object(web, "time") as clock:
            clock.monotonic.return_value = 100
            for i in range(7):
                forwarded = {"X-Forwarded-For": f"192.0.2.{i}, 198.51.100.1"}
                code, _, headers = self.request("/api/login", {"password": "bad"}, **forwarded)
                self.assertEqual(code, 401 if i < 6 else 429)
            self.assertEqual(headers["Retry-After"], "60")
            self.login()
            clock.monotonic.return_value += 60
            self.assertEqual(self.request("/api/login", {"password": "demo"}, **forwarded)[0], 200)

    def test_invalid_action_never_reaches_core(self):
        self.login()
        for data in ({"action": "switch"}, {"action": "switch", "id": "../node"},
                     {"action": "status"}, {"action": "auto", "bad": True}):
            self.assertEqual(self.request("/api/action", data)[0], 400)
        self.assertEqual(self.request("/api/action", {"action": "x" * 4096})[0], 413)
        self.assertEqual(self.request("/api/status")[0], 503)

    @patch("web.control")
    def test_settings_validate_and_require_session_and_revision(self, control):
        options = {
            "country": "all", "network": "business", "strategy": "speed", "check_seconds": 55,
            "refresh_minutes": 10, "min_mbps": 5, "max_sessions": 12, "remark": "我的出口",
        }
        data = {"settings": options, "revision": "0123456789abcdef"}
        self.assertEqual(self.request("/api/settings", data)[0], 401)
        self.login()
        self.assertEqual(self.request("/api/settings", data, Origin="https://other.invalid")[0], 403)
        self.assertEqual(self.request("/api/settings", {"settings": options})[0], 400)
        for change in (
            {"country": "Japan"}, {"network": "unused"}, {"strategy": []}, {"remark": "line\nbreak"},
            {"check_seconds": True}, {"check_seconds": 301}, {"refresh_minutes": 4}, {"min_mbps": -1},
            {"max_sessions": 5.2}, {"remark": "a" * 65}, {"PROXY_PORT": 1},
        ):
            with self.subTest(change=change):
                self.assertEqual(self.request("/api/settings", dict(data, settings=options | change))[0], 400)
        self.assertEqual(self.request("/api/action", {"action": "inspect"})[0], 400)
        self.assertEqual(self.request("/api/action", {"action": "settings"})[0], 400)
        control.assert_not_called()
        control.return_value = {"ok": True, "action_id": "job1"}
        self.assertEqual(self.request("/api/settings", data)[0], 200)
        control.assert_called_once_with(self.socket_path, {
            "action": "settings", "if_revision": data["revision"], "settings": options,
        })
        control.return_value = {"error": "设置已更新"}
        self.assertEqual(self.request("/api/settings", data)[0], 409)

    @patch("web.control")
    def test_remark_changes_only_link_fragment(self, control):
        self.login()
        link = "hysteria2://example@192.0.2.1:9990/?insecure=0"
        path = self.root / "hy2.txt"
        path.write_text(link + "#old")
        control.return_value = {"remark": "a #&/"}
        self.assertEqual(self.request("/api/link")[1]["link"], link + "#a%20%23%26%2F")
        self.assertEqual(path.read_text(), link + "#old")
        control.return_value = {"remark": ""}
        self.assertEqual(self.request("/api/link")[1]["link"], link + "#old")

    @patch("web.control")
    def test_status_validator_still_requires_login_and_uses_core_revision(self, control):
        self.login()
        revision = "1234567890abcdef"
        control.return_value = {"busy": "", "revision": revision, "checked_at": 1}
        status, data, headers = self.request("/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(data, {"busy": "", "version": web.VERSION, "checked_at": 1})
        validator = {"If-None-Match": headers["ETag"]}
        control.return_value = {"not_modified": True, "revision": revision}
        status, data, headers = self.request("/api/status", **validator)
        self.assertEqual((status, data), (304, b""))
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["ETag"], validator["If-None-Match"])
        control.assert_called_with(self.socket_path, {"action": "status", "if_revision": revision})
        control.return_value = {"busy": "check", "revision": "9876543210abcdef", "checked_at": 1}
        status, data, headers = self.request("/api/status", **validator)
        self.assertEqual((status, data["busy"]), (200, "check"))
        self.assertNotEqual(headers["ETag"], validator["If-None-Match"])
        self.request("/api/logout", {})
        control.reset_mock()
        self.assertEqual(self.request("/api/status", **validator)[0], 401)
        control.assert_not_called()

    @patch("web.control")
    def test_status_from_older_core_and_invalid_validator(self, control):
        self.login()
        control.return_value = {"busy": ""}
        status, _, headers = self.request("/api/status", **{"If-None-Match": "x" * 2048})
        self.assertEqual(status, 200)
        control.assert_called_once_with(self.socket_path, {"action": "status"})
        validator = {"If-None-Match": headers["ETag"]}
        self.assertEqual(self.request("/api/status", **validator)[:2], (304, b""))
        control.return_value = {"not_modified": True, "revision": "mismatch"}
        self.assertEqual(self.request("/api/status", **validator)[0], 503)

    def test_unix_protocol_and_conflict_status(self):
        self.login()
        commands = []
        snapshot = {"busy": "", "action_id": "", "last_action": {"id": "job1", "ok": True}}
        accepted = {"ok": True, "action_id": "job2"}
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(self.socket_path)
            listener.listen()
            listener.settimeout(3)

            def serve():
                for response in (snapshot, accepted, {"error": "切换中"}):
                    conn, _ = listener.accept()
                    with conn, conn.makefile("rb") as stream:
                        commands.append(json.loads(stream.readline()))
                        conn.sendall(json.dumps(response).encode() + b"\n")

            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            status, data, headers = self.request("/api/status")
            self.assertEqual((status, data), (200, snapshot | {"version": web.VERSION}))
            self.assertEqual(headers["Cache-Control"], "no-store")
            switch = {"action": "switch", "id": "JP_1.1.1.1_443_tcp"}
            self.assertEqual(self.request("/api/action", switch)[:2], (200, accepted))
            self.assertEqual(self.request("/api/action", switch)[:2], (409, {"error": "切换中"}))
            worker.join(timeout=3)
        self.assertEqual(commands, [{"action": "status"}, switch, switch])


if __name__ == "__main__":
    unittest.main()
