#!/usr/bin/env python3
"""Generate the private RIVPN Hysteria 2 configuration and import link."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import secrets
import tempfile
from pathlib import Path

from share_link import add_link_arguments, build_link, parse_port

CREDENTIALS = Path("/run/credentials/aimili-hy2.service")


def load_password(path: Path) -> str:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
        auth = config["auth"]
        password = auth["password"]
        if auth["type"] != "password" or not isinstance(password, str) or not password.strip():
            raise ValueError
        if config["tls"]["cert"] != str(CREDENTIALS / "cert.pem"):
            raise ValueError
        return password
    except (KeyError, TypeError, ValueError):
        raise RuntimeError("Cannot reuse RIVPN credentials, refusing to overwrite hy2.json") from None


def build_config(password: str, port: int, proxy_port: int) -> dict:
    return {
        "listen": f"0.0.0.0:{port}",
        "tls": {
            "cert": str(CREDENTIALS / "cert.pem"),
            "key": str(CREDENTIALS / "key.pem"),
        },
        "auth": {"type": "password", "password": password},
        "disableUDP": False,
        "outbounds": [{
            "name": "aimili",
            "type": "socks5",
            "socks5": {"addr": f"127.0.0.1:{proxy_port}"},
        }],
    }


def configure(args: argparse.Namespace) -> None:
    directory = args.data_dir
    config_path = directory / "hy2.json"
    link_path = directory / "hy2.txt"
    if config_path.is_symlink() or link_path.is_symlink():
        raise RuntimeError("Refusing to overwrite a symbolic link")
    if link_path.exists() and not config_path.exists():
        raise RuntimeError("Restore hy2.json to keep the existing Hysteria 2 credentials")
    password = load_password(config_path) if config_path.exists() else secrets.token_urlsafe(32)
    config = build_config(password, args.port, args.proxy_port)
    link = build_link(args.server, args.port, password, args.remark, args.sni)

    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        staged_config = Path(tmp) / config_path.name
        staged_link = Path(tmp) / link_path.name
        staged_config.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        staged_link.write_text(link + "\n", encoding="utf-8")
        staged_config.chmod(0o600)
        staged_link.chmod(0o600)

        previous = Path(tmp) / "previous"
        if config_path.exists():
            os.link(config_path, previous)
        staged_config.replace(config_path)
        try:
            staged_link.replace(link_path)
        except OSError:
            if previous.exists():
                previous.replace(config_path)
            else:
                config_path.unlink()
            raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    add_link_arguments(parser)
    parser.add_argument("--proxy-port", required=True, type=parse_port)
    parser.add_argument("--data-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        args.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = os.open(args.data_dir, os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            configure(args)
        finally:
            os.close(lock)
    except (OSError, RuntimeError) as exc:
        parser.exit(1, f"entry.py: {exc}\n")


if __name__ == "__main__":
    main()
