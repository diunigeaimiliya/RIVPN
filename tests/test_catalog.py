import base64
import gzip
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import catalog
import registry

HEADER = (
    "\ufeff*vpn_servers\r\n"
    "#IP,CountryLong,CountryShort,NumVpnSessions,Speed,Uptime,OpenVPN_ConfigData_Base64\r\n"
)


def row(ip="8.8.8.8", remote=None, extra="", payload="QUJD"):
    profile = ["proto tcp", f"remote {remote or ip} 443", extra]
    for tag in ("ca", "cert", "key"):
        kind = "CERTIFICATE" if tag != "key" else "PRIVATE KEY"
        profile.extend([f"<{tag}>", f"-----BEGIN {kind}-----", payload, f"-----END {kind}-----", f"</{tag}>"])
    encoded = base64.b64encode("\r\n".join(profile).encode()).decode()
    return f"{ip},Japan,JP,7,5000000,54321,{encoded}\r\n"


class DirectoryTests(unittest.TestCase):
    def test_skip_non_target_profiles_before_decoding(self):
        korean = row().replace("Japan,JP", "Korea Republic of,KR")
        data = HEADER + korean + row() + "*"
        with patch("catalog.base64.b64decode", wraps=base64.b64decode) as decode:
            [node] = catalog.parse_candidates(data, country="日本")
            decode.assert_called_once()
        self.assertEqual(node["country_code"], "JP")
        self.assertEqual(len(catalog.parse_vpngate_rows(data)), 2)

    def test_oversized_directory_rejected_even_with_valid_first_row(self):
        data = HEADER + row()
        with patch.object(catalog, "MAX_CATALOG_BYTES", len(data.encode())):
            self.assertEqual(len(catalog.parse_candidates(data)), 1)
            with self.assertRaises(ValueError):
                catalog.parse_candidates(data + "*")

    def test_partial_download_cannot_replace_directory(self):
        response = io.BytesIO((HEADER + row()).encode())
        response.headers = {}
        response.length = 100  # advertised bytes still missing when the peer closed
        with (
            patch("catalog.urllib.request.urlopen", return_value=response),
            self.assertRaisesRegex(ValueError, "Incomplete"),
        ):
            catalog.fetch_candidates()

    def test_only_approved_profile_options_survive(self):
        extra = "dev tun0\nauth-user-pass /other\nroute 10.1.1.0\nup /other\nplugin /other"
        data = HEADER + row(extra=extra) + row() + "*"
        response = io.BytesIO(gzip.compress(data.encode()))
        response.headers = {"Content-Encoding": "gzip"}
        with patch("catalog.urllib.request.urlopen", return_value=response):
            [node] = catalog.fetch_candidates()
        self.assertEqual(node["id"], "JP_8.8.8.8_443_tcp")
        self.assertEqual((node["country"], node["sessions"], node["speed_bps"], node["uptime_ms"]),
                         ("日本", 7, 5000000, 54321))
        for directive in extra.splitlines():
            self.assertNotIn(directive, node["config_text"])

    def test_invalid_profiles_do_not_hide_valid_rows(self):
        data = HEADER + "8.8.8.8,Japan,JP,0,0,0,%%%\n"
        data += row(ip="127.0.0.1") + row(ip="224.0.0.1") + row(remote="1.1.1.1")
        data += row(extra="remote 8.8.8.8 80") + row(payload="</key>\nup /other")
        self.assertEqual(catalog.parse_candidates(data), [])
        self.assertEqual(len(catalog.parse_candidates(data + row())), 1)

    def test_batch_limit_and_unknown_classification(self):
        nodes = [{"ip": f"8.8.8.{idx}"} for idx in range(1, 102)]
        sizes = []

        def lookup(request, timeout):
            ips = json.loads(request.data)
            sizes.append(len(ips))
            rows = [
                {"query": ip, "status": "success", "proxy": False, "hosting": False, "mobile": False}
                for ip in ips
            ]
            del rows[0]["hosting"]
            return io.BytesIO(json.dumps(rows).encode())

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cache.json"
            with patch("catalog.urllib.request.urlopen", side_effect=lookup):
                catalog.enrich_ip_info(nodes, path)
            self.assertEqual(sizes, [100, 1])
            self.assertEqual(nodes[0]["ip_type"], "")
            self.assertEqual(nodes[1]["ip_type"], "residential")
            with patch("catalog.urllib.request.urlopen") as network:
                catalog.enrich_ip_info(nodes[1:100], path)
                network.assert_not_called()
            with patch("catalog.CACHE_TTL_SECONDS", 0), patch(
                "catalog.urllib.request.urlopen", side_effect=OSError
            ), self.assertLogs(level="WARNING"):
                catalog.enrich_ip_info(nodes, path)
            self.assertEqual(nodes[1]["ip_type"], "")

    def test_existing_cache_upgrades_without_losing_usable_entries_on_failure(self):
        ip = "8.8.8.8"
        old = {"cached_at": time.time(), "ip_type": "residential", "quality": "normal", "isp": "Example"}
        response = [{
            "status": "success", "query": ip, "mobile": False, "proxy": False, "hosting": False,
            "countryCode": "JP", "as": "AS64500 Example", "isp": "Example",
        }]
        node = {"ip": ip}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cache.json"
            path.write_text(json.dumps({ip: old}))
            with patch("catalog.urllib.request.urlopen", side_effect=OSError), self.assertLogs(level="WARNING"):
                catalog.enrich_ip_info([node], path)
            self.assertEqual((node["ip_type"], node["geo_country"]), ("residential", ""))
            with patch("catalog.urllib.request.urlopen", return_value=io.BytesIO(json.dumps(response).encode())) as lookup:
                catalog.enrich_ip_info([node, {"ip": ip}], path)
            self.assertEqual(json.loads(lookup.call_args.args[0].data), [ip])
            self.assertEqual((node["geo_country"], node["asn"]), ("JP", "AS64500"))
            with patch("catalog.urllib.request.urlopen") as lookup:
                catalog.enrich_ip_info([node], path)
            lookup.assert_not_called()

    def test_new_fields_fail_independently_of_network_type(self):
        ip = "8.8.8.8"
        response = [{
            "status": "success", "query": ip, "mobile": False, "proxy": False, "hosting": True,
            "countryCode": "ZZ", "as": "AS4294967296",
        }]
        with patch("catalog.urllib.request.urlopen", return_value=io.BytesIO(json.dumps(response).encode())):
            label = catalog._lookup([ip], time.time())[ip]
        self.assertEqual((label["geo_country"], label["asn"], label["ip_type"]), ("", "", "hosting"))


class RegistrationTests(unittest.TestCase):
    report = (
        b"apnic|*|ipv4|*|2|summary\n"
        b"apnic|JP|ipv4|8.8.8.0|256|20010101|assigned\n"
        b"apnic|KR|ipv4|8.8.10.0|512|20010101|allocated\n"
    )

    def test_delegation_boundaries_and_gaps(self):
        table = registry.Allocations(io.BytesIO(self.report))
        for address, country in (
            ("8.8.7.255", ""), ("8.8.8.0", "JP"), ("8.8.8.255", "JP"), ("8.8.9.0", ""),
            ("8.8.10.0", "KR"), ("8.8.11.255", "KR"), ("8.8.12.0", ""),
        ):
            self.assertEqual(table.country(address), country)

    def test_only_three_matching_sources_support_native_label(self):
        table = registry.Allocations(io.BytesIO(self.report))
        node = {"ip": "8.8.8.8", "country_code": "JP", "ip_type": "proxy"}
        for geo, result in (("", ""), ("KR", "mismatch"), ("JP", "native")):
            node["geo_country"] = geo
            registry.annotate(node, table)
            self.assertEqual((node["nativeness"], node["ip_type"]), (result, "proxy"))
        node["country_code"] = "KR"
        registry.annotate(node, table)
        self.assertEqual(node["nativeness"], "mismatch")
        registry.annotate(node, None)
        self.assertEqual((node["registered_country"], node["nativeness"]), ("", ""))

    def test_malformed_incomplete_and_overlapping_reports_rejected(self):
        for data in (
            b"not a report", self.report.splitlines(keepends=True)[0],
            self.report.replace(b"8.8.10.0", b"8.8.8.0"), self.report.replace(b"256", b"0"),
        ):
            with self.assertRaises(ValueError):
                registry.Allocations(io.BytesIO(data))

    def test_cache_reused_and_partial_download_cannot_overwrite_it(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "apnic.gz"
            with patch("registry.urllib.request.urlopen", return_value=io.BytesIO(self.report)) as fetch:
                for _ in range(2):
                    table, ttl = registry.load(path)
                    self.assertGreater(ttl, 0)
                    self.assertEqual(table.country("8.8.8.8"), "JP")
                fetch.assert_called_once()
            previous = path.read_bytes()
            with patch.object(registry, "TTL", 0), patch(
                "registry.urllib.request.urlopen", return_value=io.BytesIO(self.report[:60])
            ), self.assertRaises(ValueError):
                registry.load(path)
            self.assertEqual(previous, path.read_bytes())
