#!/usr/bin/env python3
"""Loopback-only dashboard. The privileged VPN service owns the control socket."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
from collections import deque
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

import preferences

STATIC_DIR = Path(__file__).resolve().with_name("web")
try:
    VERSION = STATIC_DIR.with_name("VERSION").read_text(encoding="ascii").strip() or "development"
except (OSError, UnicodeError):
    VERSION = "development"

ASSETS = {
    "index.html": "text/html; charset=utf-8",
    "app.css": "text/css; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "qr.js": "text/javascript; charset=utf-8",
    "fuji.webp": "image/webp",
    "icons.svg": "image/svg+xml",
    "logo.svg": "image/svg+xml",
}
SESSION_TTL = 7 * 86400
MAX_BODY = 4096
MAX_REPLY = 1024 * 1024
COOKIE = "aimili_session"
JSON_TYPE = "application/json; charset=utf-8"


class RequestError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Sessions:
    def __init__(self, password: bytes):
        if not password.strip():
            raise RuntimeError("面板密码不能为空")
        self.password_digest = hashlib.sha256(password).digest()
        self.tokens: dict[bytes, float] = {}
        self.failures: deque[tuple[float, str]] = deque()
        self.lock = threading.Lock()

    def login(self, source: str, password: bytes, previous: str = "") -> str:
        with self.lock:
            now = time.monotonic()
            while self.failures and self.failures[0][0] <= now - 60:
                self.failures.popleft()
            if len(self.failures) >= 60 or sum(ip == source for _, ip in self.failures) >= 6:
                raise RequestError(429, "登录尝试过多，请稍后再试")
            if not secrets.compare_digest(hashlib.sha256(password).digest(), self.password_digest):
                self.failures.append((now, source))
                raise RequestError(401, "密码错误")
            self.tokens.pop(hashlib.sha256(previous.encode()).digest(), None)
            self.tokens = {key: expiry for key, expiry in self.tokens.items() if expiry > now}
            if len(self.tokens) >= 64:
                self.tokens.pop(next(iter(self.tokens)))
            token = secrets.token_urlsafe(32)
            self.tokens[hashlib.sha256(token.encode()).digest()] = now + SESSION_TTL
            return token

    def require(self, token: str, logout: bool = False) -> None:
        key = hashlib.sha256(token.encode()).digest()
        with self.lock:
            if self.tokens.get(key, 0) <= time.monotonic():
                self.tokens.pop(key, None)
                raise RequestError(401, "请先登录")
            if logout:
                del self.tokens[key]


def socket_ready(path: str) -> bool:
    # A probe must not wait for node selection or cause a status snapshot.
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(1)
            client.connect(path)
        return True
    except OSError:
        return False


def control(path: str, request: dict) -> dict:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(path)
            client.sendall(json.dumps(request, ensure_ascii=False).encode() + b"\n")
            with client.makefile("rb") as stream:
                line = stream.readline(MAX_REPLY + 1)
        if len(line) > MAX_REPLY or not line.endswith(b"\n"):
            raise ValueError("Invalid response size")
        result = json.loads(line)
        if not isinstance(result, dict):
            raise TypeError("Invalid response")
        return result
    except (OSError, ValueError, TypeError, RecursionError):
        raise RequestError(503, "核心服务暂时不可用，请稍后重试") from None


class Handler(BaseHTTPRequestHandler):
    timeout = 8
    server_version = "RIVPN"
    sys_version = ""

    def log_message(self, *args):
        # Never pass request URLs, headers or credentials to the service journal.
        pass

    def respond(self, status: int, body: bytes, mime: str, cookie: str = "", etag: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", mime)
        if status != 304:
            self.send_header("Content-Length", str(len(body)))
        if etag:
            self.send_header("ETag", etag)
        # The dashboard keeps status validators in memory. HTTP caches must not store private data.
        self.send_header("Cache-Control", "no-store" if mime == JSON_TYPE else "public, no-cache")
        if status == 429:
            self.send_header("Retry-After", "60")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", (
            "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
            "form-action 'self'; img-src 'self' data:; style-src 'self'"
        ))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if self.command != "HEAD" and status != 304:
            self.wfile.write(body)

    def json(self, data: dict, status: int = 200, cookie: str = "") -> None:
        self.respond(status, json.dumps(data).encode(), JSON_TYPE, cookie)

    def status(self) -> None:
        # Only pass a bounded revision to the core. A version change requires a fresh snapshot.
        validator = self.headers.get("If-None-Match", "")
        match = re.fullmatch(r'(?:W/)?"' + re.escape(VERSION) + r'-([0-9a-f]{16})"', validator)
        request = {"action": "status"}
        if match:
            request["if_revision"] = match[1]
        result = control(self.server.control_socket, request)
        if "error" in result:
            self.json(result, 409)
            return
        revision = result.pop("revision", "")
        if result.get("not_modified"):
            if not match or revision != match[1]:
                raise RequestError(503, "核心服务响应无效")
            self.respond(304, b"", JSON_TYPE, etag=validator)
            return
        result["version"] = VERSION
        body = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()
        # During rolling upgrades the original core always returns a full snapshot.
        if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{16}", revision):
            revision = hashlib.sha256(body).hexdigest()[:16]
        tag = f'W/"{VERSION}-{revision}"'
        self.respond(304 if match and match[1] == revision else 200, body, JSON_TYPE, etag=tag)

    def send_error(self, code, message=None, explain=None):
        self.json({"error": "请求格式或方法有误"}, code)

    def read_body(self) -> dict:
        sizes = self.headers.get_all("Content-Length", [])
        if "Transfer-Encoding" in self.headers or len(sizes) > 1:
            raise RequestError(400, "请求长度无效")
        size = sizes[0] if sizes else "0"
        if not re.fullmatch(r"[0-9]{1,10}", size):
            raise RequestError(400, "请求长度无效")
        length = int(size)
        if not length:
            return {}
        if length > MAX_BODY:
            raise RequestError(413, "请求长度超出限制")
        if (len(self.headers.get_all("Content-Type", [])) != 1
                or self.headers.get_content_type() != "application/json"
                or "Content-Encoding" in self.headers):
            raise RequestError(415, "请使用 JSON 请求")
        try:
            raw = self.rfile.read(length)
        except TimeoutError:
            raise RequestError(408, "读取请求超时") from None
        if len(raw) != length:
            raise RequestError(400, "请求长度无效")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise RequestError(400, "请求参数无效")
        return data

    def source(self) -> str:
        # Caddy appends the immediate client at the right edge of X-Forwarded-For.
        forwarded = self.headers.get_all("X-Forwarded-For", [""])[-1].rsplit(",", 1)[-1].strip()
        return str(ipaddress.ip_address(forwarded or self.client_address[0]))

    def api(self, path: str) -> None:
        for header in ("Origin", "Host", "X-Aimili", "X-Forwarded-Proto", "Sec-Fetch-Site", "Cookie"):
            if len(self.headers.get_all(header, [])) > 1:
                raise RequestError(400, "请求头无效")
        secure = self.headers.get("X-Forwarded-Proto") == "https"
        origin = ("https://" if secure else "http://") + self.headers.get("Host", "")
        if (not self.headers.get("Host") or self.headers.get("X-Aimili") != "1"
                or self.headers.get("Origin", origin) != origin
                or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"):
            raise RequestError(403, "请求来源无效")
        cookies = SimpleCookie(self.headers.get("Cookie", ""))
        token = cookies[COOKIE].value if COOKIE in cookies else ""
        post = self.command == "POST"
        attributes = "; Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if secure else "")
        if post and path == "/api/login":
            data = self.read_body()
            if set(data) != {"password"} or not isinstance(data["password"], str):
                raise RequestError(400, "请输入密码")
            token = self.server.sessions.login(self.source(), data["password"].encode(), token)
            self.json({"ok": True}, cookie=f"{COOKIE}={token}; Max-Age={SESSION_TTL}{attributes}")
            return

        logout = post and path == "/api/logout"
        if logout and self.read_body():
            raise RequestError(400, "操作无效")
        self.server.sessions.require(token, logout)
        if logout:
            self.json({"ok": True}, cookie=f"{COOKIE}=; Max-Age=0{attributes}")
            return
        if self.command == "GET" and path == "/api/link":
            try:
                link = (self.server.credentials / "hy2.txt").read_text().strip()
                if not link.startswith("hysteria2://") or len(link.split()) != 1:
                    raise ValueError()
            except (OSError, ValueError):
                raise RequestError(503, "客户端链接暂不可用") from None
            try:
                remark = control(self.server.control_socket, {"action": "remark"}).get("remark")
            except RequestError:
                remark = ""
            if remark:
                link = link.partition("#")[0] + "#" + quote(remark, safe="")
            self.json({"link": link})
            return
        if self.command == "GET" and path == "/api/status":
            return self.status()
        if post and path == "/api/settings":
            data = self.read_body()
            if set(data) != {"settings", "revision"} or not isinstance(data["revision"], str):
                raise RequestError(400, "缺少设置或版本信息")
            if not re.fullmatch("[0-9a-f]{16}", data["revision"]):
                raise RequestError(400, "设置版本无效")
            try:
                settings = preferences.validate(data["settings"])
            except ValueError as exc:
                raise RequestError(400, str(exc)) from None
            request = {"action": "settings", "if_revision": data["revision"], "settings": settings}
        elif post and path == "/api/action":
            request = self.read_body()
            action = request.get("action")
            if action not in ("refresh", "check", "auto", "switch", "inspect", "reselect"):
                raise RequestError(400, "操作无效")
            if request.keys() - {"action", "id"}:
                raise RequestError(400, "操作参数无效")
            if action in ("switch", "inspect") or "id" in request:
                node_id = request.get("id")
                if not isinstance(node_id, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}", node_id):
                    raise RequestError(400, "节点编号无效")
        else:
            raise RequestError(404, "接口不存在")
        result = control(self.server.control_socket, request)
        self.json(result, 409 if "error" in result else 200)

    def health(self) -> None:
        forwarded = any(
            name.lower() in ("forwarded", "x-real-ip") or name.lower().startswith("x-forwarded-")
            for name in self.headers
        )
        local = ipaddress.ip_address(self.client_address[0]).is_loopback and not forwarded
        ready = local and socket_ready(self.server.control_socket)
        self.json({"ok": ready}, 200 if ready else 503)

    def do_GET(self):
        path = self.path.partition("?")[0]
        try:
            if path == "/healthz" and self.command == "GET":
                return self.health()
            if path.startswith("/api/"):
                return self.api(path)
            asset = "index.html" if path == "/" else path.removeprefix("/")
            if self.command == "POST" or asset not in ASSETS or (STATIC_DIR / asset).is_symlink():
                raise RequestError(404, "资源不存在")
            try:
                body = (STATIC_DIR / asset).read_bytes()
            except OSError:
                raise RequestError(404, "资源不存在") from None
            # Caddy can serve a compressed representation of the same bytes.
            tag = '"' + hashlib.sha256(body).hexdigest() + '"'
            validators = self.headers.get("If-None-Match", "").split(",")
            fresh = any(value.strip().removeprefix("W/") in (tag, "*") for value in validators)
            self.respond(304 if fresh else 200, body, ASSETS[asset], etag="W/" + tag)
        except RequestError as error:
            self.json({"error": str(error)}, error.status)
        except (ValueError, RecursionError, CookieError):
            self.json({"error": "请求格式有误"}, 400)

    do_POST = do_HEAD = do_GET


class Panel(ThreadingHTTPServer):
    def __init__(self, port: int, credentials: Path, control_socket: str):
        self.credentials = credentials
        self.sessions = Sessions((credentials / "password").read_bytes().rstrip(b"\r\n"))
        self.control_socket = control_socket
        self.workers = threading.BoundedSemaphore(24)
        super().__init__(("127.0.0.1", port), Handler)

    def process_request(self, request, client_address):
        if not self.workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.workers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.workers.release()

    def handle_error(self, request, client_address):
        print("面板请求处理失败", flush=True)


if __name__ == "__main__":
    with Panel(
        int(os.environ.get("PANEL_PORT", "9988")),
        Path(os.environ["CREDENTIALS_DIRECTORY"]),
        os.environ.get("CONTROL_SOCKET", "/run/aimili-vpngate-minimal/control.sock"),
    ) as panel:
        panel.serve_forever()
