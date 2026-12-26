"""Local lookups in APNIC's IPv4 delegation report. No node IPs are sent to APNIC."""
from __future__ import annotations

import gzip
import http.client
import ipaddress
import logging
import re
import tempfile
import time
import urllib.request
import zlib
from array import array
from bisect import bisect_right
from pathlib import Path
from typing import BinaryIO

REPORT = "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest"
MAX_BYTES = 8 * 1024 * 1024
TTL = 7 * 86400
logger = logging.getLogger(__name__)


class Allocations:
    """Sorted, inclusive ranges with two country-code bytes per entry."""

    def __init__(self, stream: BinaryIO):
        self.starts = array("I")
        self.ends = array("I")
        self.countries = bytearray()
        remaining = MAX_BYTES
        expected = 0
        while raw := stream.readline(1025):
            remaining -= len(raw)
            if remaining < 0 or len(raw) > 1024:
                raise ValueError("Oversized APNIC report")
            if not raw.startswith(b"apnic|") or b"|ipv4|" not in raw:
                continue
            fields = raw.strip().split(b"|")
            if fields[:4] == [b"apnic", b"*", b"ipv4", b"*"] and len(fields) == 6:
                expected = int(fields[4])
                continue
            _, code, _, address, count, _, status = fields
            if status not in (b"assigned", b"allocated") or not re.fullmatch(b"[A-Z]{2}", code):
                raise ValueError("Invalid APNIC delegation")
            start = int(ipaddress.IPv4Address(address.decode("ascii")))
            end = start + int(count) - 1
            if not start <= end < 2**32 or (self.ends and start <= self.ends[-1]):
                raise ValueError("Invalid IPv4 range")
            self.starts.append(start)
            self.ends.append(end)
            self.countries.extend(code)
        if not expected or len(self.starts) != expected:
            raise ValueError("Incomplete APNIC report")

    def country(self, ip: str) -> str:
        address = int(ipaddress.IPv4Address(ip))
        index = bisect_right(self.starts, address) - 1
        if index < 0 or address > self.ends[index]:
            return ""
        code = self.countries[index * 2:index * 2 + 2].decode("ascii")
        return "" if code in ("AP", "EU", "ZZ") else code


def load(path: Path) -> tuple[Allocations, float]:
    """Return a verified table and its remaining cache lifetime in seconds."""
    try:
        age = time.time() - path.stat().st_mtime
        if 0 <= age < TTL:
            with gzip.open(path, "rb") as stream:
                return Allocations(stream), TTL - age
    except FileNotFoundError:
        pass
    except (OSError, EOFError, ValueError, zlib.error):
        logger.warning("Ignoring invalid APNIC cache")

    request = urllib.request.Request(REPORT, headers={"User-Agent": "RIVPN"})
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        temp = Path(directory) / path.name
        deadline = time.monotonic() + 30
        with urllib.request.urlopen(request, timeout=10) as response, gzip.open(temp, "wb", compresslevel=1) as out:
            remaining = MAX_BYTES
            while chunk := response.read(65536):
                remaining -= len(chunk)
                if remaining < 0 or time.monotonic() > deadline:
                    raise ValueError("APNIC download exceeded limits")
                out.write(chunk)
            if getattr(response, "length", None):
                raise http.client.IncompleteRead(b"")
        with gzip.open(temp, "rb") as stream:
            table = Allocations(stream)
        temp.chmod(0o600)
        temp.replace(path)
        return table, TTL


def annotate(node: dict, table: Allocations | None) -> None:
    """Compare delegation, geolocation and the advertised country independently of IP type."""
    registered = table.country(node["ip"]) if table else ""
    geo = node.get("geo_country", "")
    advertised = node["country_code"]
    node["registered_country"] = registered
    node["nativeness"] = ""
    if registered and geo and advertised:
        node["nativeness"] = "native" if registered == geo == advertised else "mismatch"
