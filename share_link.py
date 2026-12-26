#!/usr/bin/env python3
"""Build a Hysteria 2 client URI with certificate verification enabled."""
from __future__ import annotations

import argparse
import getpass
import ipaddress
import re
from urllib.parse import quote, urlencode


def parse_port(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be in the range 1–65535")
    return port


def parse_server(value: str) -> str:
    if re.fullmatch(r"[0-9.]+", value):
        try:
            return str(ipaddress.IPv4Address(value))
        except ValueError:
            raise argparse.ArgumentTypeError("invalid IPv4 address") from None
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    if len(value) > 253 or not all(re.fullmatch(label, part) for part in value.split(".")):
        raise argparse.ArgumentTypeError("expected an IPv4 address or host name")
    return value


def add_link_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--server", required=True, type=parse_server)
    parser.add_argument("--port", default=9990, type=parse_port)
    parser.add_argument("--sni", type=parse_server, help="TLS certificate name, defaults to --server")
    parser.add_argument("--remark", default="RIVPN")


def build_link(server: str, port: int, password: str, remark: str, sni: str | None = None) -> str:
    query = urlencode({"sni": sni or server, "insecure": "0"})
    return f"hysteria2://{quote(password, safe='')}@{server}:{port}/?{query}#{quote(remark, safe='')}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    add_link_arguments(parser)
    args = parser.parse_args()
    password = getpass.getpass("Hysteria 2 password: ")
    if not password:
        parser.error("password is required")
    print(build_link(password=password, **vars(args)))


if __name__ == "__main__":
    main()
