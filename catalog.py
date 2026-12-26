"""VPNGate directory, restricted OpenVPN profiles and cached IP labels."""
from __future__ import annotations

import base64
import csv
import gzip
import http.client
import io
import ipaddress
import json
import logging
import re
import tempfile
import time
import urllib.request
from collections.abc import Iterable
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)
VPNGATE_API = "https://www.vpngate.net/api/iphone/"
IPINFO_API = (
    "http://ip-api.com/batch?lang=zh-CN&"
    "fields=status,query,country,countryCode,regionName,city,isp,as,proxy,hosting,mobile"
)
USER_AGENT = "RIVPN"
MAX_CATALOG_BYTES = 8 * 1024 * 1024
CACHE_TTL_SECONDS = 7 * 86400
IP_FIELDS = ("location", "region", "city", "isp", "ip_type", "quality", "geo_country", "asn")
COUNTRIES = {
    "JP": "日本", "KR": "韩国", "US": "美国", "HK": "香港", "TW": "台湾",
    "SG": "新加坡", "TH": "泰国", "RU": "俄罗斯", "UA": "乌克兰",
    "ID": "印度尼西亚", "RO": "罗马尼亚", "VN": "越南", "MY": "马来西亚",
    "CN": "中国", "GB": "英国", "CA": "加拿大", "DE": "德国", "AU": "澳大利亚",
}


def _directory_lines(stream: io.BufferedIOBase) -> Iterable[str]:
    # Keep one encoded row in memory at a time, even for compressed responses.
    remaining = MAX_CATALOG_BYTES
    header = True
    while raw := stream.readline(remaining + 1):
        remaining -= len(raw)
        if remaining < 0:
            raise ValueError("VPNGate directory is too large")
        line = raw.decode("utf-8-sig", errors="replace")
        if not line.strip() or line.startswith("*"):
            continue
        yield line.removeprefix("#") if header else line
        header = False


def parse_vpngate_rows(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(_directory_lines(io.BytesIO(text.encode()))))


def _number(value: str | int | None) -> int:
    return int(value) if re.fullmatch(r"[0-9]{1,18}", str(value)) else 0


def _pem(config: str, tag: str) -> str:
    # Never copy unvalidated text between OpenVPN tags into a root-run profile.
    block = config.partition(f"<{tag}>")[2]
    pem, end, _ = block.partition(f"</{tag}>")
    kind = r"(?:RSA |EC )?PRIVATE KEY" if tag == "key" else "CERTIFICATE"
    pattern = rf"-----BEGIN ({kind})-----\n[A-Za-z0-9+/=\n]+\n-----END \1-----"
    if not end or not re.fullmatch(pattern, pem.strip()):
        raise ValueError(f"Invalid inline {tag}")
    return f"<{tag}>\n{pem.strip()}\n</{tag}>"


def _profile(config: str, ip: str) -> tuple[str, int, str]:
    address = ipaddress.IPv4Address(ip)
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("Invalid VPNGate IP")
    config = config.replace("\r\n", "\n")
    directives = [line.split() for line in config.splitlines() if line.lstrip().startswith(("proto", "remote"))]
    [remote] = [parts for parts in directives if parts[0] == "remote"]
    [protocol] = [parts for parts in directives if parts[0] == "proto"]
    _, host, port_text = remote
    _, proto = protocol
    port = _number(port_text)
    if host != ip or not 1 <= port <= 65535 or proto not in ("tcp", "udp"):
        raise ValueError("Invalid VPNGate endpoint")

    # Rebuild the known VPNGate profile. The caller manages the device, login
    # and routing. No downloaded commands, file paths or extra remotes survive.
    lines = [
        "client", "nobind", "persist-key", "persist-tun",
        f"proto {proto}", f"remote {ip} {port}", "cipher AES-128-CBC", "auth SHA1",
        _pem(config, "ca"), _pem(config, "cert"), _pem(config, "key"),
    ]
    return proto, port, "\n".join(lines) + "\n"


def _country_code(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch("[A-Z]{2}", value) or value in ("AP", "EU", "ZZ"):
        return ""
    return value


def _asn(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    match = re.match(r"AS([1-9][0-9]{0,9})(?: |$)", value)
    if match and int(match[1]) < 2**32:
        return "AS" + match[1]
    return ""


def validated_candidate(source: dict) -> dict[str, Any]:
    """Rebuild the endpoint and public metadata for both downloaded and cached nodes."""
    ip = source["ip"]
    code = source["country_code"]
    if not isinstance(ip, str) or not isinstance(code, str) or not re.fullmatch("[A-Z]{2}", code):
        raise ValueError("Invalid VPNGate location")
    if not isinstance(source["config_text"], str):
        raise TypeError("Invalid VPNGate configuration")
    proto, port, config = _profile(source["config_text"], ip)
    country = COUNTRIES.get(code, source.get("country") or code)
    labels = {key: source.get(key, "") for key in IP_FIELDS}
    if not all(isinstance(s, str) and len(s) <= 512 for s in (country, *labels.values())):
        raise ValueError("Invalid VPNGate metadata")
    labels["geo_country"] = _country_code(labels["geo_country"])
    labels["asn"] = _asn(labels["asn"])
    return {
        "id": f"{code}_{ip}_{port}_{proto}",
        "country_code": code,
        "country": country,
        "ip": ip,
        "score": _number(source.get("score")),
        "ping": _number(source.get("ping")),
        "sessions": _number(source.get("sessions")),
        "speed_bps": _number(source.get("speed_bps")),
        "uptime_ms": _number(source.get("uptime_ms")),
        "remote_host": ip,
        "remote_port": port,
        "proto": proto,
        "config_text": config,
        "probe_status": "not_checked",
        "latency_ms": 0,
        "active": False,
        **labels,
    }


def _candidates(stream: io.BufferedIOBase, country: str | None) -> list[dict[str, Any]]:
    candidates = []
    seen = set()
    for row in csv.DictReader(_directory_lines(stream)):
        ip = row.get("IP") or ""
        code = (row.get("CountryShort") or "").upper()
        location = COUNTRIES.get(code, row.get("CountryLong") or code)
        if ip in seen or (country is not None and location != country):
            continue
        try:
            encoded = row.get("OpenVPN_ConfigData_Base64") or ""
            candidates.append(validated_candidate({
                "config_text": base64.b64decode(encoded, validate=True).decode("utf-8"),
                "country_code": code,
                "country": row.get("CountryLong"),
                "ip": ip,
                "score": row.get("Score"),
                "ping": row.get("Ping"),
                "sessions": row.get("NumVpnSessions"),
                "speed_bps": row.get("Speed"),
                "uptime_ms": row.get("Uptime"),
            }))
        except ValueError:
            continue
        seen.add(ip)
    return candidates


def parse_candidates(text: str, country: str | None = None) -> list[dict[str, Any]]:
    return _candidates(io.BytesIO(text.encode()), country)


def fetch_candidates(country: str | None = None) -> list[dict[str, Any]]:
    request = urllib.request.Request(
        VPNGATE_API,
        headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip", "Accept": "text/plain,*/*"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        if response.headers.get("Content-Encoding", "").lower() == "gzip":
            with gzip.GzipFile(fileobj=response) as stream:
                nodes = _candidates(stream, country)
        else:
            nodes = _candidates(response, country)
        # HTTPResponse.readline can reach EOF before the advertised body ends.
        if getattr(response, "length", None):
            raise ValueError("Incomplete VPNGate directory")
    if not nodes:
        raise ValueError("VPNGate returned no valid profiles")
    return nodes


def _load_cache(path: Path, now: float) -> dict[str, dict[str, Any]]:
    try:
        cache = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(cache, dict):
        return {}
    return {
        ip: item for ip, item in cache.items()
        if isinstance(item, dict)
        and isinstance(item.get("cached_at"), (int, float))
        and 0 <= now - item["cached_at"] < CACHE_TTL_SECONDS
        and all(isinstance(item.get(key, ""), str) and len(item.get(key, "")) <= 512 for key in IP_FIELDS)
    }


def _save_cache(path: Path, cache: dict[str, dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        temp = Path(directory) / path.name
        temp.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
        temp.chmod(0o600)
        temp.replace(path)


def _lookup(ips: list[str], now: float) -> dict[str, dict[str, Any]]:
    request = urllib.request.Request(
        IPINFO_API,
        data=json.dumps(ips).encode(),
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        rows = json.loads(response.read(512 * 1024))
    if not isinstance(rows, list):
        raise TypeError("Expected IP label list")
    labels = {}
    for item in rows:
        if not isinstance(item, dict) or item.get("status") != "success" or item.get("query") not in ips:
            continue
        if not all(isinstance(item.get(field), bool) for field in ("mobile", "proxy", "hosting")):
            continue
        if item["mobile"]:
            ip_type, quality = "mobile", "mobile"
        elif item["proxy"]:
            ip_type, quality = "proxy", "proxy"
        elif item["hosting"]:
            ip_type, quality = "hosting", "datacenter"
        else:
            ip_type, quality = "residential", "normal"
        country, region, city, isp = (item.get(key) or "" for key in ("country", "regionName", "city", "isp"))
        if not all(isinstance(field, str) and len(field) <= 160 for field in (country, region, city, isp)):
            continue
        labels[item["query"]] = {
            "ip_type": ip_type,
            "quality": quality,
            "location": " ".join(field for field in (country, region, city) if field),
            "region": region,
            "city": city,
            "isp": isp,
            "geo_country": _country_code(item.get("countryCode")),
            "asn": _asn(item.get("as")),
            "cached_at": now,
        }
    return labels


def enrich_ip_info(nodes: list[dict[str, Any]], cache_path: Path) -> None:
    """Apply cached labels and fetch misses in groups of up to 100 public IPs."""
    now = time.time()
    cache = _load_cache(cache_path, now)
    # Older caches are still usable while we fill in missing location and ASN fields.
    addresses = dict.fromkeys(node["ip"] for node in nodes)
    missing = [ip for ip in addresses if not all(key in cache.get(ip, {}) for key in IP_FIELDS)]
    changed = False
    for start in range(0, len(missing), 100):
        try:
            labels = _lookup(missing[start:start + 100], now)
        except (OSError, ValueError, TypeError, http.client.HTTPException) as exc:
            logger.warning("IP label lookup failed: %s", exc)
            break
        if labels:
            cache.update(labels)
            changed = True
    for node in nodes:
        label = cache.get(node["ip"], {})
        node.update({key: label.get(key, "") for key in IP_FIELDS})
        node["geo_country"] = _country_code(node["geo_country"])
        node["asn"] = _asn(node["asn"])
    if changed:
        try:
            _save_cache(cache_path, cache)
        except OSError as exc:
            logger.warning("IP label cache write failed: %s", exc)
