import os
import stat
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import quote

import deploy


class DeployTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        stack.enter_context(patch.dict(os.environ, {}, clear=True))
        stack.enter_context(patch.multiple(
            deploy, SOURCE=self.root / "source", APP=self.root / "app", TLS=self.root / "tls",
            CONF=self.root / "config", UNITS=self.root / "units", BACKUPS=self.root / "backups",
        ))
        self.output = stack.enter_context(patch.object(deploy, "output", return_value=""))
        self.process = stack.enter_context(patch.object(deploy.subprocess, "run"))
        stack.enter_context(patch("builtins.print"))
        self.process.return_value.returncode = 0

    def test_first_install_presets(self):
        for flags, country, port, device, table, suffix in (
            ([], "全球", 7928, "tun0", 100, ""),
            (["all"], "全球", 7928, "tun0", 100, ""),
            (["us"], "us", 7928, "tun0", 100, ""),
            (["jp"], "日本", 7928, "tun0", 100, ""),
            (["kr"], "韩国", 7938, "tun1", 101, "-kr"),
        ):
            with self.subTest(flags=flags):
                args = deploy.arguments([*flags, "--server", "1.1.1.1"])
                cfg, remark = deploy.settings(args, deploy.existing_settings())
                self.assertEqual(cfg, {
                    "SERVER_IP": "1.1.1.1", "HY2_PORT": 9990, "PANEL_PORT": 9988,
                    "PREFERRED_COUNTRY": country, "PROXY_PORT": port, "TUN_DEVICE": device,
                    "ROUTE_TABLE_ID": table, "DATA_DIR": "/opt/aimili-minimal-data" + suffix,
                })
                self.assertEqual(remark, "RIVPN-" + country)
        self.output.assert_not_called()

    def test_rebrand_only_the_legacy_default_remark(self):
        old = {"PREFERRED_COUNTRY": "日本", "SERVER_IP": "1.1.1.1", "REMARK": "Aimili-日本"}
        self.assertEqual(deploy.settings(deploy.arguments([]), old)[1], "RIVPN-日本")
        old["REMARK"] = "My Tokyo"
        self.assertEqual(deploy.settings(deploy.arguments([]), old)[1], "My Tokyo")

    def test_auto_detect_falls_back_and_rejects_nonpublic_addresses(self):
        self.output.side_effect = ["invalid", "1.1.1.1"]
        cfg, _ = deploy.settings(deploy.arguments([]), {})
        self.assertEqual(cfg["SERVER_IP"], "1.1.1.1")
        self.output.side_effect = ["127.0.0.1", "192.168.10.1"]
        with self.assertRaisesRegex(ValueError, "--server"):
            deploy.settings(deploy.arguments([]), {})

    def test_upgrade_keeps_legacy_values_and_decodes_remark(self):
        deploy.CONF.mkdir()
        deploy.TLS.mkdir()
        (deploy.CONF / "instance.env").write_text(
            'PREFERRED_COUNTRY="韩国"\nSERVER_IP=1.1.1.1\nHY2_PORT=10990\n'
            "PROXY_PORT=7999\nTUN_DEVICE=custom2\nROUTE_TABLE_ID=155\nDATA_DIR=/var/lib/aimili-test\n"
        )
        (deploy.TLS / "Caddyfile").write_text("{\n}\nhttps://1.1.1.1:12998 {\n}\n")
        remark = "韩国 #2 + home"
        (deploy.CONF / "hy2.txt").write_text("hysteria2://example@1.1.1.1:10990/#" + quote(remark))
        old = deploy.existing_settings()
        previous, name = deploy.settings(deploy.arguments([]), old)
        self.assertEqual(name, remark)
        self.assertEqual(previous, {
            "SERVER_IP": "1.1.1.1", "HY2_PORT": 10990, "PANEL_PORT": 12998,
            "PREFERRED_COUNTRY": "韩国", "PROXY_PORT": 7999, "TUN_DEVICE": "custom2",
            "ROUTE_TABLE_ID": 155, "DATA_DIR": "/var/lib/aimili-test",
        })
        flags = ["--panel-port", "13998", "--hy2-port", "11990", "--remark", "new"]
        updated, name = deploy.settings(deploy.arguments(flags), old)
        self.assertEqual(updated, previous | {"PANEL_PORT": 13998, "HY2_PORT": 11990})
        self.assertEqual(name, "new")
        self.output.assert_not_called()

    def test_old_systemd_installation_reserves_shared_xray_target(self):
        deploy.UNITS.mkdir()
        (deploy.UNITS / "aimili-vpngate-minimal.service").write_text(
            "ExecStart=/usr/bin/python3 /opt/aimili-vpngate-minimal/aimili_minimal.py\n"
            "Environment=PREFERRED_COUNTRY=韩国\nEnvironment=PROXY_PORT=7938\n"
            "Environment=TUN_DEVICE=tun3\nEnvironment=ROUTE_TABLE_ID=103\n"
        )
        old = deploy.existing_settings()
        flags = ["--server", "1.1.1.1"]
        cfg, _ = deploy.settings(deploy.arguments(flags), old)
        self.assertEqual(cfg["PREFERRED_COUNTRY"], "韩国")
        self.assertEqual(cfg["TUN_DEVICE"], "tun3")
        self.assertEqual(cfg["ROUTE_TABLE_ID"], 103)
        self.assertNotEqual(cfg["PROXY_PORT"], 7938)
        with self.assertRaises(ValueError):
            deploy.settings(deploy.arguments([*flags, "--proxy-port", "7938"]), old)

    def test_reject_unsafe_paths_and_network_settings(self):
        for flag, value in (
            ("--data-dir", "/"), ("--data-dir", "/var/lib"), ("--data-dir", "/opt/../etc"),
            ("--data-dir", "/opt/data\nUSER=root"), ("--data-dir", "/opt/data;cmd"),
            ("--tun", "tun0/../x"), ("--route-table", "255"), ("--server", "127.0.0.1"),
            ("--server", "224.1.1.1"), ("--server", "2001:db8::1"), ("--port", "65536"),
            ("--port", "443"), ("--panel-port", "7928"), ("--proxy-port", "17988"),
        ):
            with self.subTest(flag=flag, value=value), self.assertRaises(ValueError):
                deploy.settings(deploy.arguments([flag, value]), {"SERVER_IP": "1.1.1.1"})
        self.output.assert_not_called()
        self.process.assert_not_called()

    def preflight(self):
        for name in deploy.PROGRAM:
            path = deploy.SOURCE / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        args = deploy.arguments(["--preflight", "--server", "1.1.1.1"])
        cfg, _ = deploy.settings(args, {})
        cfg["DATA_DIR"] = str(self.root / "data")
        return cfg

    def test_preflight_refuses_unrelated_or_symlinked_paths(self):
        cfg = self.preflight()
        data = Path(cfg["DATA_DIR"])
        data.mkdir()
        (data / "other-app").touch()
        with self.assertRaises(ValueError):
            deploy.check_host(cfg, {})
        alias = self.root / "alias"
        alias.symlink_to(data, target_is_directory=True)
        (data / ".aimili").touch()
        for path in (alias, deploy.APP / "data", deploy.TLS):
            with self.subTest(path=path), self.assertRaises(ValueError):
                deploy.check_host(cfg | {"DATA_DIR": str(path)}, {})
        self.process.assert_not_called()

    def test_preflight_rejects_foreign_routes_and_interfaces(self):
        cfg = self.preflight()
        net = self.root / "net"
        net.mkdir()
        with patch.object(deploy, "Path", side_effect=lambda root, name: net / name):
            for routes, rules in (
                ('[{"table":100,"dev":"eth0"}]', "[]"),
                ("[]", '[{"table":"10100","oif":"eth1"}]'),
            ):
                self.output.side_effect = [routes, rules]
                with self.assertRaises(ValueError):
                    deploy.check_routing(cfg, {})
            (net / "tun0").mkdir()
            self.output.side_effect = ["[]", "[]"]
            with self.assertRaises(ValueError):
                deploy.check_routing(cfg, {})
            self.output.side_effect = ['[{"table":100,"dev":"tun0"}]', '[{"table":"100","oif":"tun0"}]']
            deploy.check_routing(cfg, {"TUN_DEVICE": "tun0"})

    @patch("deploy.check_routing")
    def test_preflight_checks_pid_and_transport_for_each_listener(self, routing):
        cfg = self.preflight()
        ports = {80: "aimili-tls", 9988: "aimili-tls", 17988: "aimili-web",
                 7928: "aimili-vpngate-minimal", 9990: "aimili-hy2"}
        owners = {name: str(100 + index) for index, name in enumerate(ports.values())}

        def listing(*args):
            if args[0] == "systemctl":
                return owners[args[-1]]
            self.assertEqual(args[0], "ss")
            port = int(args[-1].removeprefix(":"))
            self.assertIn("u" if port == 9990 else "t", args[1])
            pid = owners[ports[port]]
            result = f'users:(("aimili",pid={pid},fd=3))'
            if port == conflict:
                result += '\nusers:(("other",pid=999,fd=5))'
            return result

        self.output.side_effect = listing
        conflict = None
        deploy.check_host(cfg, {})
        routing.assert_called_once_with(cfg, {})
        for conflict in ports:
            with self.subTest(port=conflict), self.assertRaisesRegex(ValueError, str(conflict)):
                deploy.check_host(cfg, {})
        self.process.assert_not_called()

    def test_in_place_install_normalizes_permissions_for_service_users(self):
        source = self.root / "web.py"
        source.write_text("original")
        source.chmod(0o600)
        deploy.replace(source, source, 0o644)
        self.assertEqual(source.read_text(), "original")
        self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o644)

    def test_reuse_private_snapshots_of_binaries_only(self):
        binary = deploy.APP / "bin/hysteria"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"binary")
        deploy.CONF.mkdir()
        credential = deploy.CONF / "password"
        credential.write_bytes(b"original")
        previous = deploy.backup()
        (deploy.BACKUPS / "previous").write_text(previous.name)
        current = deploy.backup()
        shared = current / binary.relative_to("/")
        self.assertTrue(shared.samefile(previous / binary.relative_to("/")))
        self.assertFalse(shared.samefile(binary))
        name = credential.relative_to("/")
        self.assertFalse((current / name).samefile(previous / name))
        binary.write_bytes(b"changed")
        fresh = deploy.backup() / binary.relative_to("/")
        self.assertEqual(shared.read_bytes(), b"binary")
        self.assertEqual(fresh.read_bytes(), b"changed")

    def test_repeated_install_skips_backup_and_service_restart(self):
        cfg = {"DATA_DIR": str(self.root / "data")}
        with (
            patch.object(deploy, "existing_settings", return_value={"SERVER_IP": "1.1.1.1"}),
            patch.object(deploy, "settings", return_value=(cfg, "test")),
            patch.object(deploy, "check_host"),
            patch.object(deploy, "prepare", return_value=("hy", "caddy", "crt")),
            patch.object(deploy, "current_installation", return_value=True),
            patch.object(deploy, "backup") as backup,
            patch.object(deploy, "activate") as activate,
            patch.object(deploy, "show_result") as result,
        ):
            deploy.install(deploy.arguments([]))
        activate.assert_not_called()
        backup.assert_not_called()
        result.assert_called_once_with(cfg, 0, 180)

    def test_same_version_changed_config_requires_activation(self):
        deployed = self.root / "live"
        candidate = self.root / "new"
        deployed.write_bytes(b"old")
        deployed.chmod(0o600)
        candidate.write_bytes(b"new")
        info = Mock(st_mode=0o100600, st_uid=0)
        with patch.object(Path, "stat", return_value=info):
            self.assertFalse(deploy.is_current(candidate, deployed, 0o600))
            candidate.write_bytes(b"old")
            self.assertTrue(deploy.is_current(candidate, deployed, 0o600))
            self.assertFalse(deploy.is_current(candidate, deployed, 0o644))

    def test_restore_copies_previous_files_and_removes_only_new_targets(self):
        deploy.APP.mkdir()
        deploy.CONF.mkdir()
        deploy.UNITS.mkdir()
        script = deploy.APP / "install.sh"
        password = deploy.CONF / "password"
        unit = deploy.UNITS / "aimili-web.service"
        original = {
            script: ("script", 0o755), password: ("old", 0o600),
            unit: (f"ExecStart={deploy.APP}/web.py", 0o644),
        }
        for path, (content, mode) in original.items():
            path.write_text(content)
            path.chmod(mode)
        self.process.side_effect = lambda cmd, **kwargs: Mock(returncode=int(cmd[1] == "is-enabled"))
        snapshot = deploy.backup()
        self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o700)
        script.unlink()
        password.write_text("updated")
        password.chmod(0o644)
        unit.unlink()
        added = deploy.APP / "VERSION"
        added.touch()
        unrelated = deploy.CONF / "unmanaged"
        unrelated.touch()
        deploy.restore(snapshot)
        for path, (content, mode) in original.items():
            self.assertEqual(path.read_text(), content)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
        self.assertFalse(added.exists())
        self.assertTrue(unrelated.exists())
        commands = [tuple(call.args[0]) for call in self.process.call_args_list]
        self.assertIn(("systemctl", "start", unit.name), commands)
        self.assertNotIn(("systemctl", "enable", unit.name), commands)

    def test_rollback_without_backup_does_not_change_live_files(self):
        deploy.CONF.mkdir()
        password = deploy.CONF / "password"
        password.write_text("current")
        with self.assertRaises(ValueError):
            deploy.install(deploy.arguments(["--rollback"]))
        self.assertEqual(password.read_text(), "current")
        self.process.assert_not_called()

    def test_incomplete_or_corrupt_backup_fails_before_services_stop(self):
        deploy.CONF.mkdir()
        deploy.UNITS.mkdir()
        (deploy.UNITS / "aimili-web.service").write_text(f"ExecStart={deploy.APP}/web.py")
        password = deploy.CONF / "password"
        password.write_text("previous")
        snapshot = deploy.backup()
        saved = snapshot / password.relative_to("/")
        password.write_text("current")
        self.process.reset_mock()
        for variant in ("missing", "corrupt"):
            with self.subTest(variant=variant):
                if variant == "missing":
                    saved.unlink()
                else:
                    saved.write_text("corrupt")
                with self.assertRaises(ValueError):
                    deploy.restore(snapshot)
                self.assertEqual(password.read_text(), "current")
                self.process.assert_not_called()


if __name__ == "__main__":
    unittest.main()
