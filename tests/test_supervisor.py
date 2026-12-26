import io
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import aimili_minimal as core
from tunnel import Tunnel


def candidate(ip):
    profile = ["proto udp", f"remote {ip} 443"]
    for tag in ("ca", "cert", "key"):
        kind = "CERTIFICATE" if tag != "key" else "PRIVATE KEY"
        profile.extend([f"<{tag}>", f"-----BEGIN {kind}-----", "QUJD", f"-----END {kind}-----", f"</{tag}>"])
    return {
        "id": f"JP_{ip}_443_udp", "ip": ip, "country": core.PREFERRED_COUNTRY, "country_code": "JP",
        "ip_type": core.PREFERRED_IP_TYPE, "quality": core.PREFERRED_QUALITY,
        "proto": "udp", "score": 1, "config_text": "\n".join(profile),
    }


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        data = Path(directory.name)
        override = patch.object(core, "DATA_DIR", data)
        override.start()
        self.addCleanup(override.stop)
        self.manager = core.Manager(Mock(device="aim0", server_address=("127.0.0.1", 7928)))
        self.old = candidate("1.1.1.1")
        self.new = candidate("8.8.8.8")
        self.manager.nodes = [self.old, self.new]
        self.manager.active = self.old
        self.manager.tunnel = Mock(device="aim0")
        self.staging = Mock(device="aim0b")
        self.manager.slots = [self.manager.tunnel, self.staging]
        self.manager.check_at = self.manager.refresh_at = time.monotonic() + 120
        self.manager.publish()
        self.valid = {"proxy_ip": self.old["ip"], "exit_country": "JP", "proxy_latency_ms": 105}
        self.cache = core.DATA_DIR / "last_good.json"

    @patch("proxy.start_proxy")
    @patch("proxy.probe_exit")
    def test_wrong_exit_keeps_current_route_and_public_data_private(self, probe, start):
        start.return_value.server_address = ("127.0.0.1", 9000)
        probe.return_value = {"proxy_ip": self.new["ip"], "exit_country": "SG"}
        self.assertFalse(self.manager.switch(self.new, "manual"))
        self.assertIs(self.manager.active, self.old)
        self.assertEqual(self.manager.gateway.device, "aim0")
        self.manager.tunnel.close.assert_not_called()
        self.staging.close.assert_called_once()
        start.return_value.close.assert_called_once()
        self.assertNotIn("config_text", self.manager.snapshot["nodes"][0])
        self.assertNotIn("BEGIN", (core.DATA_DIR / "nodes.json").read_text())

    @patch("proxy.start_proxy")
    @patch("proxy.probe_exit")
    def test_recovery_rebuilds_profile_and_rechecks_before_activation(self, probe, start):
        self.manager.record(self.valid)
        self.assertEqual(self.cache.stat().st_mode & 0o777, 0o600)
        saved = json.loads(self.cache.read_text())
        saved["node"]["config_text"] += "\nup /untrusted\n"
        saved["node"]["private_extra"] = "unexpected"
        self.cache.write_text(json.dumps(saved))
        manager = core.Manager(Mock(device=None))
        manager.slots = [self.staging]
        self.assertFalse(manager.snapshot["proxy_ok"])
        self.assertIsNone(manager.gateway.device)
        self.assertNotIn("private_extra", manager.snapshot["nodes"][0])
        self.assertNotIn("BEGIN", json.dumps(manager.snapshot))
        start.return_value.server_address = ("127.0.0.1", 9000)
        probe.return_value = dict(self.valid, proxy_ip=self.new["ip"])
        self.assertFalse(manager.select())
        self.assertIsNone(manager.gateway.device)
        self.assertNotIn("untrusted", self.staging.start.call_args.args[0])
        probe.return_value = self.valid
        self.assertTrue(manager.switch(manager.nodes[0], "manual"))
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(manager.gateway.device, self.staging.device)
        self.assertTrue(manager.snapshot["proxy_ok"])

    def test_reject_stale_mismatched_and_exposed_recovery_data(self):
        self.manager.record(self.valid)
        saved = json.loads(self.cache.read_text())
        self.assertIsNotNone(core.recovery_candidate())
        for invalid in (
            dict(saved, verified_at=time.time() - core.RECOVERY_TTL),
            dict(saved, node=dict(self.old, ip=self.new["ip"])),
            dict(saved, node=dict(self.old, ip_type="hosting")),
            dict(saved, node=dict(self.old, config_text=1)),
            {"node": None},
        ):
            self.cache.write_text(json.dumps(invalid))
            self.assertIsNone(core.recovery_candidate())
        self.cache.write_text(json.dumps(saved))
        self.cache.chmod(0o644)
        self.assertIsNone(core.recovery_candidate())

    @patch("catalog.enrich_ip_info")
    @patch("catalog.fetch_candidates")
    @patch("proxy.probe_exit")
    def test_stalled_directory_allows_check_and_failover(self, probe, fetch, enrich):
        release = threading.Event()

        def delayed(country):
            release.wait(5)
            return [self.new.copy()]

        fetch.side_effect = delayed
        probe.return_value = self.valid
        self.manager.refresh_at = 0
        self.manager.step()
        self.addCleanup(self.manager.worker.join, 1)
        self.addCleanup(release.set)
        status = self.manager.request("status")
        self.assertTrue(status["refreshing"])
        self.assertFalse(status["busy"])
        request = self.manager.request("check")
        self.assertTrue(request["ok"])
        self.assertIn("error", self.manager.request("refresh"))
        self.assertEqual(self.manager.request("status")["action_id"], request["action_id"])
        self.manager.step()
        result = self.manager.snapshot["last_action"]
        self.assertTrue(result["ok"])
        self.assertEqual(result["id"], request["action_id"])
        self.manager.tunnel.alive = False
        self.manager.check_at = 0
        with patch.object(self.manager, "switch", return_value=True) as switch:
            self.manager.step()
            switch.assert_called_once_with(self.new, "auto")
        self.assertTrue(self.manager.worker.is_alive())
        release.set()
        self.manager.worker.join(1)
        self.manager.active = self.old
        self.manager.step()
        self.assertFalse(self.manager.snapshot["refreshing"])
        self.assertEqual(self.manager.snapshot["last_action"], result)
        self.assertIs(self.manager.active, self.old)

    @patch("catalog.fetch_candidates", side_effect=OSError("test outage"))
    def test_refresh_error_keeps_nodes_and_reports_action_with_backoff(self, fetch):
        for delay in (30, 60, 120, 240, 300, 300):
            ticket = self.manager.request("refresh")["action_id"]
            self.manager.step()
            self.manager.worker.join(1)
            self.manager.step()
            status = self.manager.request("status")
            self.assertFalse(status["busy"])
            self.assertFalse(status["action_id"])
            self.assertEqual(status["last_action"]["id"], ticket)
            self.assertFalse(status["last_action"]["ok"])
            self.assertIn(str(delay), status["last_action"]["message"])
            self.assertAlmostEqual(self.manager.refresh_at - time.monotonic(), delay, delta=1)
            self.assertEqual(len(self.manager.nodes), 2)
            self.assertIs(self.manager.active, self.old)

    @patch("catalog.enrich_ip_info")
    @patch("catalog.fetch_candidates")
    def test_worker_rejects_late_download_before_lookup(self, fetch, enrich):
        fetch.return_value = [self.new]
        with self.assertLogs("aimili", level="WARNING"):
            self.manager._fetch(deadline=time.monotonic() - 1)
        enrich.assert_not_called()
        action, nodes, _ = self.manager.commands.get_nowait()
        self.assertEqual(action, "directory")
        self.assertIsNone(nodes)

    @patch("catalog.enrich_ip_info")
    @patch("catalog.fetch_candidates")
    def test_expired_request_discards_late_result(self, fetch, enrich):
        release = threading.Event()

        def delayed(country):
            release.wait(5)
            return [self.old.copy()]

        fetch.side_effect = delayed
        ticket = self.manager.request("refresh")["action_id"]
        self.manager.step()
        self.addCleanup(self.manager.worker.join, 1)
        self.addCleanup(release.set)
        self.manager.refresh_at = 0
        self.manager.step()
        result = self.manager.snapshot["last_action"]
        self.assertEqual(result["id"], ticket)
        self.assertFalse(result["ok"])
        release.set()
        self.manager.worker.join(1)
        self.manager.step()
        self.assertEqual(self.manager.snapshot["last_action"], result)
        self.assertEqual(len(self.manager.nodes), 2)
        ticket = self.manager.request("refresh")["action_id"]
        self.manager.step()
        self.manager.worker.join(1)
        self.manager.step()
        self.assertEqual(self.manager.snapshot["last_action"]["id"], ticket)
        self.assertTrue(self.manager.snapshot["last_action"]["ok"])
        self.assertEqual(len(self.manager.nodes), 1)
        self.assertEqual(self.manager.backoff, 30)

    def test_manual_switch_failure_is_reported_separately_from_auto_checks(self):
        self.staging.start.side_effect = OSError("timeout")
        ticket = self.manager.request("switch", self.new["id"])["action_id"]
        self.manager.step()
        self.manager.record(self.valid)
        status = self.manager.request("status")
        self.assertEqual(status["last_action"]["id"], ticket)
        self.assertFalse(status["last_action"]["ok"])
        self.assertIn(self.new["ip"], status["last_action"]["message"])
        self.assertTrue(status["proxy_ok"])
        self.assertEqual(status["proxy_ip"], self.old["ip"])
        self.assertFalse(status["busy"])

    def test_revision_changes_when_queued_completed_and_restarted(self):
        manager = self.manager
        initial = manager.request("status")["revision"]
        self.assertEqual(manager.request("status", if_revision=initial), {
            "not_modified": True, "revision": initial,
        })
        ticket = manager.request("auto")["action_id"]
        queued = manager.request("status", if_revision=initial)
        self.assertEqual(queued["action_id"], ticket)
        self.assertNotEqual(queued["revision"], initial)
        self.assertTrue(manager.request("status", if_revision=queued["revision"])["not_modified"])
        manager.step()
        done = manager.request("status", if_revision=queued["revision"])
        self.assertEqual(done["last_action"]["id"], ticket)
        self.assertNotEqual(done["revision"], queued["revision"])
        restarted = core.Manager(Mock())
        self.assertNotEqual(restarted.request("status")["revision"], done["revision"])

    def test_registration_metadata_has_its_own_revision_and_does_not_change_eligibility(self):
        manager = self.manager
        self.old.update(geo_country="JP", asn="AS64500")
        self.new.update(geo_country="JP", ip_type="hosting")
        manager.publish()
        original = manager.request("status")
        table = Mock()
        table.country.side_effect = lambda ip: "JP" if ip == self.old["ip"] else "KR"
        manager.commands.put(("registry", table, time.monotonic() + 300))
        manager.step()
        result = manager.request("status", if_revision=original["revision"])
        self.assertEqual([n["nativeness"] for n in result["nodes"]], ["native", "mismatch"])
        self.assertEqual(result["eligible"], original["eligible"])
        self.assertEqual([n["nativeness"] for n in original["nodes"]], ["", ""])
        with patch("registry.load", side_effect=TimeoutError), self.assertLogs(level="WARNING"):
            manager._fetch_registry()
        manager.step()
        self.assertIs(manager.active, self.old)
        self.assertEqual([n["nativeness"] for n in manager.snapshot["nodes"]], ["", ""])

    def test_connected_relay_tracks_new_labels_even_after_leaving_directory(self):
        self.manager.record(self.valid)
        self.new.update(ip_type="proxy", quality="proxy")
        updated = {"ip": self.old["ip"], "ip_type": "mobile", "asn": "AS64500", "geo_country": "JP"}
        self.manager.finish_refresh(([self.new], updated))
        status = self.manager.request("status")
        self.assertTrue(status["proxy_ok"])
        self.assertEqual(status["eligible"], [])
        self.assertEqual(len(status["nodes"]), 2)
        [active] = [node for node in status["nodes"] if node["active"]]
        self.assertEqual((active["asn"], active["ip_type"]), ("AS64500", "mobile"))
        self.assertIn("error", self.manager.request("switch", self.new["id"]))
        self.manager.finish_refresh(([self.new], {"ip": "9.9.9.9", "asn": "AS64501"}))
        self.assertEqual(self.manager.active["asn"], "AS64500")

    def test_inspect_directory_without_selectable_nodes_and_keep_it_during_outage(self):
        manager = self.manager
        manager.active = None
        self.new.update(ip_type="hosting", quality="datacenter")
        manager.finish_refresh(([self.new], {}))
        self.assertEqual(manager.snapshot["eligible"], [])
        self.assertEqual(manager.snapshot["nodes"][0]["ip_type"], "hosting")
        self.old.update(ip_type="", quality="")
        manager.finish_refresh(([self.old], {}))
        self.assertEqual(manager.snapshot["nodes"][0]["ip_type"], "hosting")
        self.assertGreater(manager.backoff, 30)

    @patch("proxy.probe_exit")
    def test_manual_action_queued_during_health_check_precedes_automatic_retry(self, probe):
        def schedule(*args):
            self.manager.request("switch", self.new["id"])
            raise ValueError("exit mismatch")

        probe.side_effect = schedule
        self.manager.check_at = 0
        self.manager.step()
        self.assertIsNone(self.manager.active)
        self.assertTrue(self.manager.pending)
        probe.side_effect = None
        probe.return_value = dict(self.valid, proxy_ip=self.new["ip"])
        with patch("proxy.start_proxy") as start:
            start.return_value.server_address = ("127.0.0.1", 9000)
            self.manager.step()
        self.assertIs(self.manager.active, self.new)
        self.assertEqual(self.manager.snapshot["mode"], "manual")
        self.assertEqual(probe.call_count, 2)

    def test_automatic_retry_skips_just_failed_exit(self):
        self.manager.nodes = [self.old]
        self.manager.tunnel.alive = False
        self.manager.check_at = 0
        with patch.object(self.manager, "switch") as switch:
            self.manager.step()
            switch.assert_not_called()
            self.assertGreater(self.manager.check_at, time.monotonic())
            self.old["failed_at"] -= core.INTERVAL
            self.manager.check_at = 0
            self.manager.step()
            switch.assert_called_once_with(self.old, "auto")

    def test_exit_wakes_manager_only_for_current_process(self):
        slot = Tunnel("testaim0", 189, core.DATA_DIR, self.manager.tunnel_exited)
        slot.process = Mock(stdout=io.StringIO("Initialization Sequence Completed\n"))
        slot.process.poll.return_value = None
        with patch.object(Path, "exists", return_value=True):
            slot._wait_ready(1)
        self.manager.check_at = time.monotonic() + 1
        with patch.object(self.manager, "check") as check:
            self.manager.step()
            check.assert_not_called()
            self.manager.tunnel_exited(self.manager.tunnel.process)
            self.manager.step()
            check.assert_called_once_with(False)

    def test_disk_errors_keep_status_live_and_retry_only_dirty_files(self):
        with patch.object(core, "atomic_write", side_effect=OSError("disk full")) as write:
            self.manager.publish()
            write.assert_not_called()
            with self.assertLogs("aimili", level="WARNING"):
                self.manager.publish("test update")
            self.assertEqual(self.manager.request("status")["last_check_message"], "test update")
        self.manager.publish()
        disk = json.loads((core.DATA_DIR / "state.json").read_text())
        self.assertEqual(disk["last_check_message"], "test update")

    @patch("subprocess.Popen", side_effect=OSError("cannot start OpenVPN"))
    def test_startup_error_cleans_staged_profile(self, process):
        slot = Tunnel("testaim0", 189, core.DATA_DIR)
        with self.assertRaises(OSError):
            slot.start(self.new["config_text"])
        slot.close()
        self.assertFalse(slot.profile.exists())

    def test_failed_checks_disable_proxy(self):
        self.manager.tunnel.alive = False
        self.manager.check(False)
        self.assertIsNone(self.manager.gateway.device)
        self.assertFalse(self.manager.snapshot["proxy_ok"])
        self.assertIsNone(self.manager.active)
        self.assertGreater(self.old["failed_at"], 0)

    @patch("subprocess.check_output")
    def test_do_not_share_route_tables(self, output):
        output.side_effect = [b'[{"table":"189"}]', b'[]', b'[{"table":"189","oif":"another"}]']
        slot = Tunnel("testaim0", 189, core.DATA_DIR)
        self.assertFalse(slot.available())
        self.assertFalse(slot.available())

    @patch.object(core, "BATCH", 1)
    def test_retry_older_failure_first(self):
        self.manager.active = None
        self.old["failed_at"] = 20
        self.new["failed_at"] = 10
        with patch.object(self.manager, "switch", return_value=True) as switch:
            self.manager.select()
            switch.assert_called_once_with(self.new, "auto")
