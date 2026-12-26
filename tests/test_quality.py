import json
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import quality

IP = "8.8.8.8"
OTHER = "1.1.1.1"
SAMPLE = {
    "network": {"type": "Residential", "provider": "unneeded"},
    "location": {"country_code": "JP", "city_name": "unneeded"},
    "detections": {"vpn": True, "proxy": False, "risk": 99},
}


class QualityTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "quality.json"
        self.now = 20000 * quality.DAY + 120
        self.patch("quality.time.time", side_effect=lambda: self.now)
        self.key = self.patch("quality.os.getenv", return_value="")
        self.https = self.patch("quality.http.client.HTTPSConnection")
        self.connection = self.https.return_value
        self.response = self.connection.getresponse.return_value.__enter__.return_value
        self.response.status = 200
        self.response.length = 0
        self.response.read.return_value = json.dumps({"status": "ok", IP: SAMPLE}).encode()
        self.lookup = quality.Lookup(self.path)

    def patch(self, name, **kwargs):
        mock = patch(name, **kwargs)
        self.addCleanup(mock.stop)
        return mock.start()

    def test_https_whitelist_cache_isolation_and_expiry(self):
        result = self.lookup.update([IP, IP, "127.0.0.1", "224.1.1.1", "invalid"])
        self.assertEqual(self.https.call_args.args[0], "proxycheck.io")
        tls = self.https.call_args.kwargs["context"]
        self.assertEqual(tls.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(tls.check_hostname)
        self.assertEqual(self.connection.request.call_args.args, ("GET", "/v3/" + IP))
        self.assertEqual(result[IP], {
            "network_type": "Residential", "network_country": "JP",
            "is_vpn": True, "is_proxy": False, "quality_at": self.now,
        })
        result[IP]["network_type"] = "Hosting"
        self.assertEqual(self.lookup.cached()[IP]["network_type"], "Residential")
        self.assertEqual(quality.Lookup(self.path).cached(), self.lookup.cached())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("unneeded", self.path.read_text())
        self.now += quality.DAY
        self.assertEqual(self.lookup.cached(), {})
        self.assertEqual(quality.Lookup(self.path).cached(), {})
        self.https.assert_called_once()

    def test_unknown_fields_are_not_negative_evidence(self):
        self.response.read.return_value = json.dumps({
            "status": "warning",
            IP: {"network": {"type": "Unlisted"}, "location": {"country_code": "ZZ"},
                 "detections": {"vpn": False, "proxy": 0}},
            OTHER: {"network": None, "detections": {"vpn": "false"}},
            "9.9.9.9": SAMPLE,
        }).encode()
        self.assertEqual(self.lookup.update([IP, OTHER]), {IP: {
            "network_type": "", "network_country": "", "is_vpn": False,
            "is_proxy": None, "quality_at": self.now,
        }})
        with self.assertRaisesRegex(ValueError, "未返回有效数据"):
            self.lookup.update([OTHER], manual=True)

    def test_manual_refresh_reuses_only_recent_rows(self):
        original = self.lookup.update([IP])
        self.now += 59
        self.assertEqual(self.lookup.update([IP], manual=True), original)
        self.now += 1
        self.assertEqual(self.lookup.update([IP]), original)
        self.https.assert_called_once()
        self.assertEqual(self.lookup.update([IP], manual=True)[IP]["quality_at"], self.now)
        self.assertEqual(self.https.call_count, 2)

    def test_denied_and_malformed_replies_do_not_replace_valid_evidence(self):
        previous = self.lookup.update([IP])
        self.now += 60
        self.response.read.return_value = b'{"status":"denied","message":"private detail"}'
        with self.assertRaisesRegex(ValueError, "限流"):
            self.lookup.update([IP], manual=True)
        self.now += 3600
        self.response.read.return_value = b'{"status":"ok",'
        self.assertEqual(self.lookup.update([OTHER]), previous)
        self.assertEqual(quality.Lookup(self.path).cached(), previous)
        self.assertNotIn("private detail", self.path.read_text())

    def test_cache_is_filtered_on_restore(self):
        self.path.write_text(json.dumps({"rows": {
            IP: {"network_type": "Business", "is_proxy": "no", "quality_at": self.now, "private": "x"},
            OTHER: {"network_type": "Residential", "quality_at": self.now + 1},
            "127.0.0.1": {"network_type": "Residential", "quality_at": self.now},
        }}))
        self.assertEqual(quality.Lookup(self.path).cached(), {
            IP: {"network_type": "Business", "network_country": "", "is_vpn": None,
                 "is_proxy": None, "quality_at": self.now},
        })
        self.https.assert_not_called()

    def test_utc_budget_survives_restart_and_leaves_manual_reserve(self):
        ips = [f"8.8.4.{i}" for i in range(1, 101)]
        with patch("quality._request", side_effect=self.success) as network:
            self.assertEqual(list(self.lookup.update(ips)), ips[:80])
            self.assertEqual([ip for call in network.call_args_list for ip in call.args[0]], ips[:80])
            self.assertTrue(all(len(",".join(call.args[0])) <= 191 for call in network.call_args_list))
            network.reset_mock()
            restarted = quality.Lookup(self.path)
            restarted.update(ips)
            network.assert_not_called()
            for ip in ips[80:]:
                restarted.update([ip], manual=True)
            with self.assertRaisesRegex(ValueError, "额度"):
                quality.Lookup(self.path).update([OTHER], manual=True)
            self.now += quality.DAY - 120
            result = restarted.update([OTHER])
            self.assertIn(OTHER, result)
            self.assertEqual(len(result), 101)

    @staticmethod
    def success(batch, key):
        return {ip: SAMPLE for ip in batch}

    def test_personal_key_is_encoded_and_never_saved_or_reported(self):
        self.key.return_value = "dummy&example"
        lookup = quality.Lookup(self.path)
        self.response.status = 302
        with self.assertRaisesRegex(ValueError, "暂时不可用") as error:
            lookup.update([IP], manual=True)
        self.connection.request.assert_called_once()
        self.assertEqual(self.connection.request.call_args.args[1], f"/v3/{IP}?key=dummy%26example")
        self.assertNotIn("dummy", str(error.exception))
        self.assertNotIn("dummy", self.path.read_text())
        self.connection.close.assert_called_once()

    def test_registered_budget_is_per_address_even_in_batches(self):
        self.key.return_value = "example"
        ips = [f"8.8.{i // 256}.{i % 256}" for i in range(1000)]
        with patch("quality._request", side_effect=self.success) as network:
            rows = quality.Lookup(self.path).update(ips)
            self.assertEqual(list(rows), ips[:950])
            self.assertEqual(network.call_count, 80)
            self.assertTrue(all(len(call.args[0]) <= 12 for call in network.call_args_list))

    def test_rate_limit_and_timeout_preserve_valid_evidence(self):
        previous = self.lookup.update([IP])
        self.now += 60
        self.response.status = 429
        self.response.getheader.return_value = "120"
        with self.assertRaisesRegex(ValueError, "限流"):
            self.lookup.update([IP], manual=True)
        restarted = quality.Lookup(self.path)
        self.assertEqual(restarted.update([OTHER]), previous)
        self.assertEqual(self.https.call_count, 2)
        self.now += 120
        self.connection.request.side_effect = TimeoutError("private request")
        with self.assertRaisesRegex(ValueError, "暂时不可用"):
            restarted.update([IP], manual=True)
        self.assertEqual(restarted.cached(), previous)
        self.assertEqual(json.loads(self.path.read_text())["used"], 3)

    def test_cannot_send_without_durable_reservation(self):
        with patch.object(self.lookup, "_save", side_effect=OSError):
            self.assertEqual(self.lookup.update([IP]), {})
            with self.assertRaisesRegex(ValueError, "磁盘"):
                self.lookup.update([IP], manual=True)
        self.https.assert_not_called()
        self.lookup.update([IP])
        self.assertEqual(json.loads(self.path.read_text())["used"], 1)

    def test_manual_and_automatic_workers_do_not_duplicate_or_overwrite(self):
        started = threading.Event()
        finish = threading.Event()

        def delayed(batch, key):
            if batch == [IP]:
                started.set()
                finish.wait(3)
            return self.success(batch, key)

        with patch("quality._request", side_effect=delayed) as network:
            worker = threading.Thread(target=self.lookup.update, args=([IP],))
            worker.start()
            try:
                self.assertTrue(started.wait(2))
                self.assertEqual(self.lookup.cached(), {})
                with self.assertRaisesRegex(ValueError, "正在检测"):
                    self.lookup.update([IP], manual=True)
                self.assertIn(OTHER, self.lookup.update([OTHER], manual=True))
            finally:
                finish.set()
                worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(network.call_count, 2)
            self.assertEqual(set(quality.Lookup(self.path).cached()), {IP, OTHER})
