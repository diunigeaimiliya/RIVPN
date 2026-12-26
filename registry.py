"""Look up IPv4 delegations locally in the NRO's combined report for all five RIRs."""
from __future__ import annotations

import gzip
import logging
import re
import socket
import sys
import tempfile
import time
import urllib.request
import zlib
from array import array
from bisect import bisect_right
from pathlib import Path
from typing import BinaryIO

REPORT = "https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats"
MAX_BYTES = 96 * 1024 * 1024
MAX_RANGES = 1_000_000
TTL = 7 * 86400
logger = logging.getLogger(__name__)

# The compact cache uses native unsigned integers. An architecture or registry
# ordering change invalidates the index instead of misinterpreting old records.
REGISTRIES = (b"afrinic", b"apnic", b"arin", b"lacnic", b"ripencc")
NAMES = ("AFRINIC", "APNIC", "ARIN", "LACNIC", "RIPE NCC")
CACHE_HEADER = b"RIVPN-RIR-1|" + sys.byteorder.encode() + b"|" + b"|".join(REGISTRIES) + b"\n"


def _ipv4(value: str) -> int:
    try:
        return int.from_bytes(socket.inet_pton(socket.AF_INET, value), "big")
    except OSError as exc:
        raise ValueError("Invalid IPv4 address") from exc


def _country(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch("[A-Z]{2}", value) or value in ("AP", "EU", "ZZ", "XX"):
        return ""
    return value


class Allocations:
    """Sorted, inclusive ranges. Each label contains the RIR index and country code."""

    def __init__(self, stream: BinaryIO, *, cached: bool = False):
        self.starts = array("I")
        self.ends = array("I")
        self.labels = bytearray()
        if cached:
            self._read_index(stream)
        else:
            self._read_report(stream)

    def _read_report(self, stream: BinaryIO) -> None:
        remaining = MAX_BYTES
        deadline = time.monotonic() + 90
        expected = count = 0
        previous_end = -1
        while raw := stream.readline(1025):
            remaining -= len(raw)
            if remaining < 0 or len(raw) > 1024 or time.monotonic() > deadline:
                raise ValueError("NRO report exceeded download limits")
            if b"|ipv4|" not in raw:
                # The NRO report is grouped by resource type. Once the IPv4
                # section is complete, avoid downloading the entire IPv6 tail.
                if count and b"|ipv6|" in raw:
                    break
                continue
            fields = raw.strip().split(b"|", 7)
            if len(fields) == 6 and fields[1:4] == [b"*", b"ipv4", b"*"] and fields[5] == b"summary":
                if expected or fields[0] not in (b"nro", *REGISTRIES):
                    raise ValueError("Invalid IPv4 summary")
                expected = int(fields[4])
                if not 0 < expected <= MAX_RANGES:
                    raise ValueError("Invalid IPv4 record count")
                continue
            rir, code, resource, address, size, _, status = fields[:7]
            if not expected or resource != b"ipv4" or not re.fullmatch(b"[A-Z]{2}", code):
                raise ValueError("Invalid IPv4 delegation")
            start = _ipv4(address.decode("ascii"))
            end = start + int(size) - 1
            if not previous_end < start <= end < 2**32:
                raise ValueError("Invalid IPv4 range")
            previous_end = end
            count += 1
            if status in (b"reserved", b"available"):
                continue
            if status not in (b"assigned", b"allocated") or rir not in REGISTRIES:
                raise ValueError("Invalid IPv4 allocation")
            label = bytes([REGISTRIES.index(rir)]) + code
            if self.ends and start == self.ends[-1] + 1 and self.labels[-3:] == label:
                self.ends[-1] = end
            else:
                self.starts.append(start)
                self.ends.append(end)
                self.labels.extend(label)
        if not self.starts or count != expected:
            raise ValueError("Incomplete IPv4 delegation report")

    def _read_index(self, stream: BinaryIO) -> None:
        if stream.read(len(CACHE_HEADER)) != CACHE_HEADER:
            raise ValueError("Unsupported RIR cache")
        count = int.from_bytes(stream.read(4), "big")
        if not 0 < count <= MAX_RANGES:
            raise ValueError("Invalid cache size")
        self.starts.fromfile(stream, count)
        self.ends.fromfile(stream, count)
        self.labels.extend(stream.read(count * 3))
        # Reading to EOF also verifies gzip's checksum.
        if len(self.labels) != count * 3 or stream.read(1):
            raise ValueError("Invalid RIR cache length")
        previous_end = -1
        for index, start in enumerate(self.starts):
            end = self.ends[index]
            offset = 3 * index
            if not previous_end < start <= end or self.labels[offset] >= len(NAMES):
                raise ValueError("Invalid RIR cache entry")
            code = self.labels[offset + 1:offset + 3]
            if not code.isalpha() or not code.isupper():
                raise ValueError("Invalid delegation country")
            previous_end = end

    def save(self, path: Path) -> None:
        with tempfile.TemporaryDirectory(dir=path.parent) as directory:
            temp = Path(directory) / path.name
            with gzip.open(temp, "wb", compresslevel=1) as out:
                out.write(CACHE_HEADER)
                out.write(len(self.starts).to_bytes(4, "big"))
                out.write(self.starts)
                out.write(self.ends)
                out.write(self.labels)
            temp.chmod(0o600)
            temp.replace(path)

    def _offset(self, ip: str) -> int:
        address = _ipv4(ip)
        index = bisect_right(self.starts, address) - 1
        if index < 0 or address > self.ends[index]:
            return -1
        return index * 3

    def country(self, ip: str) -> str:
        offset = self._offset(ip)
        if offset < 0:
            return ""
        return _country(self.labels[offset + 1:offset + 3].decode("ascii"))

    def registry(self, ip: str) -> str:
        offset = self._offset(ip)
        return NAMES[self.labels[offset]] if offset >= 0 else ""


def load(path: Path) -> tuple[Allocations, float]:
    """Return a verified global IPv4 index and the remaining cache lifetime."""
    try:
        age = time.time() - path.stat().st_mtime
        if 0 <= age < TTL:
            with gzip.open(path, "rb") as stream:
                return Allocations(stream, cached=True), TTL - age
    except FileNotFoundError:
        pass
    except (OSError, EOFError, ValueError, zlib.error):
        logger.warning("Ignoring invalid RIR cache")

    request = urllib.request.Request(REPORT, headers={"User-Agent": "RIVPN"})
    with urllib.request.urlopen(request, timeout=15) as response:
        table = Allocations(response)
    try:
        table.save(path)
    except OSError as exc:
        logger.warning("Cannot save RIR cache: %s", exc)
    return table, TTL


def annotate(node: dict, table: Allocations | None, *, geo_country: str | None = None) -> None:
    """Compare the RIR, geolocation and advertised country without affecting node selection."""
    if geo_country is not None:
        node["geo_country"] = _country(geo_country)
    registered = table.country(node["ip"]) if table else ""
    rir = table.registry(node["ip"]) if table else ""
    node["registry"] = rir if rir in NAMES else ""
    node["registered_country"] = registered
    geo = _country(node.get("geo_country", ""))
    advertised = _country(node.get("country_code", ""))
    node["nativeness"] = ""
    if registered and geo and advertised:
        node["nativeness"] = "native" if registered == geo == advertised else "mismatch"
