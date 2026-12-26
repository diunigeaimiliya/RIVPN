"""Time-stamped ProxyCheck v3 observations and a per-instance UTC query budget."""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import ssl
import tempfile
import threading
import time
from contextlib import suppress
from pathlib import Path
from urllib.parse import urlencode

DAY = 86400
# The provider can reject long, comma-separated URL paths before parsing the request.
# Twelve full-length IPv4 addresses use at most 191 path characters.
BATCH = 12
MAX_RESPONSE = 512 * 1024
NETWORK_TYPES = ("Residential", "Business", "Wireless", "Hosting")


def _public(ip: str) -> bool:
    if not isinstance(ip, str):
        return False
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return address.is_global and not address.is_multicast and not address.is_reserved


def _evidence(kind, country, vpn, proxy, timestamp: int) -> dict:
    if kind not in NETWORK_TYPES:
        kind = ""
    if not isinstance(country, str) or not re.fullmatch("[A-Z]{2}", country) or country in ("AP", "EU", "ZZ"):
        country = ""
    vpn = vpn if isinstance(vpn, bool) else None
    proxy = proxy if isinstance(proxy, bool) else None
    if not kind and not country and vpn is None and proxy is None:
        return {}
    return {
        "network_type": kind, "network_country": country,
        "is_vpn": vpn, "is_proxy": proxy, "quality_at": timestamp,
    }


def _parse(row: dict, now: int) -> dict:
    def field(section, key):
        data = row.get(section)
        return data.get(key) if isinstance(data, dict) else None

    return _evidence(field("network", "type"), field("location", "country_code"),
                     field("detections", "vpn"), field("detections", "proxy"), now)


class _Limited(Exception):
    """Retry delay in seconds. Never pass an upstream URL or message to the UI."""


def _request(ips: list[str], key: str) -> dict:
    # Use a direct, verified connection. Do not follow redirects with the API key.
    path = "/v3/" + ",".join(ips)
    if key:
        path += "?" + urlencode({"key": key})
    connection = http.client.HTTPSConnection("proxycheck.io", timeout=8, context=ssl.create_default_context())
    try:
        connection.request("GET", path, headers={"Accept": "application/json", "User-Agent": "RIVPN"})
        with connection.getresponse() as response:
            if response.status in (403, 429):
                retry = response.getheader("Retry-After") or ""
                delay = int(retry) if re.fullmatch("[0-9]{1,6}", retry) else 3600
                raise _Limited(max(60, min(DAY, delay)))
            if response.status != 200:
                raise ValueError("Unexpected HTTP status")
            body = response.read(MAX_RESPONSE + 1)
            if len(body) > MAX_RESPONSE or response.length:
                raise ValueError("Invalid response size")
    finally:
        connection.close()
    result = json.loads(body)
    if not isinstance(result, dict):
        raise TypeError("Invalid response")
    if result.get("status") == "denied":
        raise _Limited(3600)
    if result.get("status") not in ("ok", "warning"):
        raise ValueError("Lookup failed")
    return result


class Lookup:
    """Share one instance between the automatic worker and manual checks."""

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._pending: set[str] = set()
        self._key = os.getenv("PROXYCHECK_API_KEY", "").strip()
        self._limit, self._automatic = (1000, 950) if self._key else (100, 80)
        self._rows: dict[str, dict] = {}
        self._day = self._used = self._auto_used = self._retry_at = 0
        self._load()

    def _load(self) -> None:
        now = int(time.time())
        try:
            with self.path.open("rb") as stream:
                state = json.loads(stream.read(1024 * 1024))
        except (OSError, ValueError, RecursionError):
            return
        if not isinstance(state, dict):
            return
        if state.get("day") == now // DAY:
            self._day = now // DAY
            used = state.get("used")
            auto = state.get("auto_used")
            if type(used) is int and type(auto) is int and 0 <= auto <= used <= 1000:
                self._used, self._auto_used = used, auto
        retry = state.get("retry_at")
        if type(retry) is int and now < retry <= now + DAY:
            self._retry_at = retry
        rows = state.get("rows")
        if not isinstance(rows, dict):
            return
        for ip, row in rows.items():
            if not _public(ip) or not isinstance(row, dict):
                continue
            stamp = row.get("quality_at")
            if type(stamp) is int and 0 <= now - stamp < DAY:
                item = _evidence(row.get("network_type"), row.get("network_country"),
                                 row.get("is_vpn"), row.get("is_proxy"), stamp)
                if item:
                    self._rows[ip] = item

    def _save(self) -> None:
        state = {"day": self._day, "used": self._used, "auto_used": self._auto_used,
                 "retry_at": self._retry_at, "rows": self._rows}
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=self.path.parent, mode="w", delete=False) as stream:
            temp = Path(stream.name)
            try:
                json.dump(state, stream, separators=(",", ":"))
                stream.flush()
                temp.replace(self.path)
            finally:
                temp.unlink(missing_ok=True)

    def cached(self) -> dict[str, dict]:
        now = int(time.time())
        with self._lock:
            return {ip: row.copy() for ip, row in self._rows.items() if 0 <= now - row["quality_at"] < DAY}

    def _reserve(self, ips: list[str], manual: bool) -> list[str]:
        now = int(time.time())
        with self._lock:
            if self._day != now // DAY:
                self._day, self._used, self._auto_used = now // DAY, 0, 0
            self._rows = {ip: row for ip, row in self._rows.items() if 0 <= now - row["quality_at"] < DAY}
            requested = [
                ip for ip in ips
                if ip not in self._rows or (manual and now - self._rows[ip]["quality_at"] >= 60)
            ]
            if not requested:
                return []
            if manual and requested[0] in self._pending:
                raise ValueError("该地址正在检测，请稍后重试")
            if now < self._retry_at:
                raise ValueError("检测服务暂时受限，请稍后重试")
            left = self._limit - self._used
            if not manual:
                left = min(left, self._automatic - self._auto_used)
            if left <= 0:
                raise ValueError("今日检测额度已用完，UTC 零点后重试")
            batch = [ip for ip in requested if ip not in self._pending][:min(left, BATCH)]
            if not batch:
                return []
            # Reserve before sending. A timeout or process restart may still cost queries.
            self._used += len(batch)
            if not manual:
                self._auto_used += len(batch)
            try:
                self._save()
            except OSError:
                self._used -= len(batch)
                if not manual:
                    self._auto_used -= len(batch)
                raise ValueError("无法保存检测额度，请检查磁盘") from None
            self._pending.update(batch)
            return batch

    def _query(self, batch: list[str]) -> None:
        rows = {}
        retry = 0
        error = ""
        try:
            data = _request(batch, self._key)
            now = int(time.time())
            for ip in batch:
                row = data.get(ip)
                if isinstance(row, dict) and (item := _parse(row, now)):
                    rows[ip] = item
            if not rows:
                error = "检测服务未返回有效数据"
        except _Limited as exc:
            retry, error = exc.args[0], "检测服务已限流，请稍后重试"
        except (OSError, ValueError, TypeError, http.client.HTTPException, RecursionError):
            retry, error = 60, "检测服务暂时不可用，请稍后重试"
        finally:
            with self._lock:
                self._pending.difference_update(batch)
                self._rows.update(rows)
                if retry:
                    self._retry_at = max(self._retry_at, int(time.time()) + retry)
                # The reservation is already durable. Keep observations in memory on a write failure.
                with suppress(OSError):
                    self._save()
        if error:
            raise ValueError(error)

    def update(self, ips: list[str], *, manual: bool = False) -> dict[str, dict]:
        if manual and (len(ips) != 1 or not _public(ips[0])):
            raise ValueError("请选择一个有效的公网 IPv4 地址")
        remaining = list(dict.fromkeys(ip for ip in ips if _public(ip)))
        try:
            while batch := self._reserve(remaining, manual):
                self._query(batch)
                completed = set(batch)
                remaining = [ip for ip in remaining if ip not in completed]
        except ValueError:
            if manual:
                raise
        return self.cached()
