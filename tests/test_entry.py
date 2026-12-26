import argparse
import json
import stat
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import entry


class EntryTest(unittest.TestCase):
    def setUp(self):
        private_dir = tempfile.TemporaryDirectory()
        self.addCleanup(private_dir.cleanup)
        directory = Path(private_dir.name)
        self.config = directory / "hy2.json"
        self.link = directory / "hy2.txt"
        self.args = argparse.Namespace(
            server="192.0.2.1", port=9990, proxy_port=7928, sni=None,
            remark="RIVPN-日本 #1", data_dir=directory,
        )

    def test_hysteria_uses_local_socks_for_tcp_and_udp(self):
        entry.configure(self.args)
        for path in (self.config, self.link):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        config = json.loads(self.config.read_text())
        self.assertEqual(config["listen"], "0.0.0.0:9990")
        self.assertEqual(config["tls"], {
            "cert": "/run/credentials/aimili-hy2.service/cert.pem",
            "key": "/run/credentials/aimili-hy2.service/key.pem",
        })
        self.assertEqual(config["auth"]["type"], "password")
        self.assertIs(config["disableUDP"], False)
        self.assertEqual(config["outbounds"], [{
            "name": "aimili", "type": "socks5", "socks5": {"addr": "127.0.0.1:7928"},
        }])
        link = urlsplit(self.link.read_text().strip())
        self.assertEqual(link.scheme, "hysteria2")
        self.assertEqual(link.hostname, self.args.server)
        self.assertEqual(link.port, 9990)
        self.assertEqual(unquote(link.fragment), self.args.remark)
        self.assertEqual(unquote(link.username), config["auth"]["password"])
        self.assertEqual(parse_qs(link.query), {"sni": [self.args.server], "insecure": ["0"]})

    def test_rebuild_after_port_or_sni_change_preserves_password(self):
        entry.configure(self.args)
        original = entry.load_password(self.config)
        self.link.unlink()
        self.args.port = 9991
        self.args.sni = "gateway.example.com"
        entry.configure(self.args)
        self.assertEqual(entry.load_password(self.config), original)
        link = urlsplit(self.link.read_text().strip())
        self.assertEqual(link.port, 9991)
        self.assertEqual(unquote(link.username), original)
        self.assertEqual(parse_qs(link.query), {"sni": [self.args.sni], "insecure": ["0"]})

    def test_link_write_error_rolls_back_server_configuration(self):
        entry.configure(self.args)
        before = self.config.read_bytes()
        self.args.port = 9991
        self.link.unlink()
        self.link.mkdir()
        with self.assertRaises(OSError):
            entry.configure(self.args)
        self.assertEqual(before, self.config.read_bytes())

    def test_refuse_to_replace_foreign_config(self):
        self.config.write_text('{"auth":{"type":"http"}}')
        with self.assertRaises(RuntimeError):
            entry.configure(self.args)
        self.assertFalse(self.link.exists())
