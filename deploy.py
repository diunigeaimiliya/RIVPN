"""Install one RIVPN instance, retaining the last working deployment for recovery."""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit

import entry

SOURCE = Path(__file__).resolve().parent
VERSION = (SOURCE / "VERSION").read_text().strip()
APP = Path("/opt/aimili-vpngate-minimal")
CONF = Path("/etc/aimili-vpngate-minimal")
TLS = Path("/opt/aimili-tls")
UNITS = Path("/etc/systemd/system")
BACKUPS = Path("/var/backups/aimili-vpngate-minimal")
SERVICES = ("aimili-tls.service", "aimili-vpngate-minimal.service", "aimili-web.service",
            "aimili-hy2.service", "aimili-renew.path")
TEMPLATES = (*SERVICES, "aimili-renew.service")
PROGRAM = (
    "VERSION", "LICENSE", "THIRD_PARTY.md", "docs/operations.md", "Caddyfile", *TEMPLATES,
    "install.sh", "check.sh", "uninstall.sh", "deploy.py", "entry.py", "share_link.py",
    "aimili_minimal.py", "proxy.py", "tunnel.py", "catalog.py", "registry.py", "web.py",
    "preferences.py", "quality.py",
    "web/index.html", "web/app.css", "web/app.js", "web/fuji.webp",
    "web/icons.svg", "web/logo.svg", "web/qr.js",
)
PRIVATE = ("hy2.json", "hy2.txt", "instance.env", "password")
HASHES = {
    # Hysteria 2 binary, Caddy archive, extracted Caddy binary.
    "amd64": (
        "907ba8c9693edb104b20582681fb7dc15639d5b64a9cbb616a7b539190a86691",
        "5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb",
        "a563843e11cbce39c557bd429ebb787d56f49d51d9bbb3292cd9b36b37a60cdf",
    ),
    "arm64": (
        "a68a61a84452ca250ce0368202521965ca9cc9d801a404f1dc9008ac6cf677a7",
        "5e377cff994fc9362a6fcf695c53f226cfca3a3ef85bd3a3687cf252d6310165",
        "762d7763ed8e303d50bf11fb0274627266907ea8c170720d7d9a6fd0b9bf5c65",
    ),
}


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def output(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def existing_settings():
    settings = {}
    if (CONF / "instance.env").is_file():
        for line in (CONF / "instance.env").read_text().splitlines():
            key, _, value = line.partition("=")
            settings[key] = value.strip('"')
    elif (UNITS / "aimili-vpngate-minimal.service").is_file():
        unit = (UNITS / "aimili-vpngate-minimal.service").read_text()
        if "/opt/aimili-vpngate-minimal/aimili_minimal.py" in unit:
            for key, value in re.findall(r"^Environment=(\w+)=(.*)$", unit, re.MULTILINE):
                settings[key] = value.strip('"')
            if settings:
                # The original shared Xray instance still points to this TCP port.
                settings["LEGACY_PROXY"] = settings.pop("PROXY_PORT", "7928")
                settings["PROXY_PORT"] = "17928" if settings["LEGACY_PROXY"] != "17928" else "17938"
    # The first dashboard build stored the port and remark only in these files.
    if "PANEL_PORT" not in settings and (TLS / "Caddyfile").is_file():
        match = re.search(r"^https://[\d.]+:(\d+)\s*\{", (TLS / "Caddyfile").read_text(), re.MULTILINE)
        if match:
            settings["PANEL_PORT"] = match[1]
    if (CONF / "hy2.txt").is_file():
        settings["REMARK"] = unquote(urlsplit((CONF / "hy2.txt").read_text().strip()).fragment)
    return settings


def arguments(argv):
    parser = argparse.ArgumentParser(prog="bash install.sh", description=f"RIVPN v{VERSION} · Hysteria 2")
    parser.add_argument("preset", nargs="?", help="all (default) or a two-letter country code")
    parser.add_argument("--country", help="initial automatic selection region, e.g. all, jp, kr, us")
    parser.add_argument("--server", help="public IPv4 for Let's Encrypt HTTP-01 (TCP/80)")
    parser.add_argument("--port", "--hy2-port", dest="port", help="Hysteria 2 UDP port (9990)")
    parser.add_argument("--panel-port", help="dashboard HTTPS port (9988)")
    parser.add_argument("--proxy-port", help="loopback proxy TCP port (7928)")
    parser.add_argument("--tun", help="TUN device (tun0)")
    parser.add_argument("--route-table", help="IPv4 routing table (100)")
    parser.add_argument("--data-dir", help="dedicated directory under /opt or /var/lib")
    parser.add_argument("--remark", help="client display name")
    parser.add_argument("--wait-seconds", type=int, default=os.getenv("WAIT_SECONDS", "180"),
                        help="time to wait for a verified exit after startup (180)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--preflight", action="store_true", help="check the host and print the plan only")
    group.add_argument("--rollback", action="store_true", help="restore the most recent upgrade backup")
    return parser.parse_args(argv)


def public_ipv4():
    for url in ("https://api.ipify.org", "https://ipv4.icanhazip.com"):
        try:
            ip = output("curl", "--noproxy", "*", "-4fsS", "--max-time", "8", url)
            address = ipaddress.IPv4Address(ip)
            if address.is_global and not address.is_multicast and not address.is_reserved:
                return ip
        except (ValueError, subprocess.SubprocessError):
            continue
    raise ValueError("Cannot detect a public IPv4 address. Provide --server YOUR_PUBLIC_IPV4")


def settings(args, old):
    def value(flag, key, default=""):
        if flag is not None:
            return flag
        return os.getenv(key, old.get(key, default))

    country = value(args.country or args.preset, "PREFERRED_COUNTRY", "全球")
    if country.lower() in ("all", "global"):
        country = "全球"
    if country.lower() in ("jp", "japan"):
        country = "日本"
    if country.lower() in ("kr", "korea", "南韩"):
        country = "韩国"
    if not country.strip() or not country.replace(" ", "").isalpha():
        raise ValueError("Invalid country")
    korea = country == "韩国"
    server = value(args.server, "SERVER_IP") or public_ipv4()
    address = ipaddress.IPv4Address(server)
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("Use a public IPv4 address")
    cfg = {
        "SERVER_IP": str(address),
        "HY2_PORT": int(value(args.port, "HY2_PORT", 9990)),
        "PANEL_PORT": int(value(args.panel_port, "PANEL_PORT", 9988)),
        "PREFERRED_COUNTRY": country,
        "PROXY_PORT": int(value(args.proxy_port, "PROXY_PORT", 7938 if korea else 7928)),
        "TUN_DEVICE": value(args.tun, "TUN_DEVICE", "tun1" if korea else "tun0"),
        "ROUTE_TABLE_ID": int(value(args.route_table, "ROUTE_TABLE_ID", 101 if korea else 100)),
        "DATA_DIR": value(args.data_dir, "DATA_DIR", "/opt/aimili-minimal-data" + ("-kr" if korea else "")),
    }
    ports = (cfg["PANEL_PORT"], cfg["PROXY_PORT"], cfg["HY2_PORT"])
    if not all(1024 <= p <= 65535 for p in ports) or len({ports[0], ports[1], 17988}) < 3:
        raise ValueError("Use ports 1024–65535 and distinct TCP ports (17988 is reserved)")
    if "LEGACY_PROXY" in old:
        cfg["LEGACY_PROXY"] = int(old["LEGACY_PROXY"])
        if cfg["PROXY_PORT"] == cfg["LEGACY_PROXY"]:
            raise ValueError("Choose a different --proxy-port from the old Xray target")
        if "HY2_PORT" not in old:
            print("Migrating from the shared Xray setup. Import the new Hysteria 2 URI.")
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,13}", cfg["TUN_DEVICE"]):
        raise ValueError("Invalid TUN name")
    if not 1 <= cfg["ROUTE_TABLE_ID"] <= 251 or not 1 <= args.wait_seconds <= 86400:
        raise ValueError("Use route table 1–251 and wait time 1–86400 seconds")
    if not re.fullmatch(r"/(?:opt|var/lib)/[\w-]+(?:/[\w-]+)*", cfg["DATA_DIR"], re.ASCII):
        raise ValueError("Use a dedicated directory under /opt or /var/lib")
    default = "RIVPN-" + country
    if old.get("PREFERRED_COUNTRY") != country or old.get("REMARK") == "Aimili-" + country:
        old = {k: v for k, v in old.items() if k != "REMARK"}
    remark = value(args.remark, "REMARK", default) or default
    if not remark.isprintable() or len(remark.encode()) > 128:
        raise ValueError("Use a printable remark of at most 128 bytes")
    return cfg, remark


def listeners(port, udp=False):
    listing = output("ss", "-Hlnup" if udp else "-Hlntp", "sport", "=", f":{port}")
    return [set(re.findall(r"pid=(\d+)", line)) for line in listing.splitlines()]


def check_paths():
    for path in targets():
        if path.is_symlink() or path.parent.resolve() != path.parent or (path.exists() and not path.is_file()):
            raise ValueError(f"Unexpected installation path: {path}")
    for unit in TEMPLATES:
        path = UNITS / unit
        if not path.exists():
            continue
        marker = str(TLS) if unit == "aimili-tls.service" else str(APP)
        if unit.startswith("aimili-renew"):
            marker = "aimili-hy2.service" if unit.endswith(".service") else "/var/lib/aimili-tls/"
        if marker not in path.read_text():
            raise ValueError(f"Unit belongs to a different installation: {path}")


def check_host(cfg, old):
    for name in PROGRAM:
        src = SOURCE / name
        if not src.is_file() or src.resolve() != src:
            raise ValueError(f"Missing release file: {name}")
    data = Path(cfg["DATA_DIR"])
    for directory in (APP, CONF, TLS, BACKUPS, data):
        if directory.resolve() != directory:
            raise ValueError(f"Use a real directory: {directory}")
    if any(data.is_relative_to(path) for path in (APP, TLS, Path("/var/lib/aimili-tls"))):
        raise ValueError("Keep the data directory separate from application files")
    if data.exists() and any(data.iterdir()) and not any(
        (data / name).is_file() for name in (".aimili", "vpngate_auth.txt")
    ):
        raise ValueError(f"Unrelated data directory: {data}")
    for directory, marker in ((APP, "aimili_minimal.py"), (TLS, "Caddyfile"), (CONF, "instance.env")):
        if directory.exists() and any(directory.iterdir()) and not (directory / marker).is_file():
            raise ValueError(f"Unrecognized installation: {directory}")
    check_paths()
    if (CONF / "instance.env").is_file() and not all((CONF / f).is_file() for f in ("password", "hy2.json")):
        raise ValueError("Incomplete installation. Restore the original password and hy2.json first")
    check_routing(cfg, old)
    for port, unit in ((80, "aimili-tls"), (cfg["PANEL_PORT"], "aimili-tls"),
                       (17988, "aimili-web"), (cfg["PROXY_PORT"], "aimili-vpngate-minimal"),
                       (cfg["HY2_PORT"], "aimili-hy2")):
        bound = listeners(port, unit == "aimili-hy2")
        if bound:
            pid = output("systemctl", "show", "-p", "MainPID", "--value", unit)
            if any(pids != {pid} for pids in bound):
                raise ValueError(f"Port {port} is already in use by another service")
    print(f"RIVPN v{VERSION} · {cfg['PREFERRED_COUNTRY']} · {cfg['TUN_DEVICE']} · table {cfg['ROUTE_TABLE_ID']}")
    print(f"Panel https://{cfg['SERVER_IP']}:{cfg['PANEL_PORT']}/ · Hysteria 2 UDP/{cfg['HY2_PORT']}", flush=True)


def check_routing(cfg, old):
    routes = json.loads(output("ip", "-j", "-N", "-4", "route", "show", "table", "all"))
    rules = json.loads(output("ip", "-j", "-N", "-4", "rule", "show"))
    for suffix, offset in (("", 0), ("b", 10000)):
        device = cfg["TUN_DEVICE"] + suffix
        table = str(cfg["ROUTE_TABLE_ID"] + offset)
        used = [route for route in routes if str(route.get("table")) == table]
        applied = [rule for rule in rules if str(rule.get("table")) == table]
        if any(route.get("dev") != device for route in used) or any(r.get("oif") != device for r in applied):
            raise ValueError(f"IPv4 table {table} belongs to another service")
        if Path("/sys/class/net", device).exists() and (cfg["TUN_DEVICE"] != old.get("TUN_DEVICE") or not applied):
            raise ValueError(f"Interface {device} is in use")


def checksum(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def matches(path, expected):
    return path.is_file() and checksum(path) == expected


def download(url, path, digest):
    print(f"下载并校验 {path.name} …", flush=True)
    run("curl", "-fsSL", "--proto", "=https", "--retry", "2", "--max-time", "180", url, "-o", path)
    if not matches(path, digest):
        raise ValueError(f"SHA256 mismatch for {path.name}")


def binaries(work):
    arch = output("dpkg", "--print-architecture")
    if arch not in HASHES:
        raise ValueError(f"Unsupported CPU: {arch}")
    hy_hash, archive_hash, caddy_hash = HASHES[arch]
    hy = APP / "bin/hysteria"
    caddy = TLS / "caddy"
    if not matches(hy, hy_hash):
        hy = work / "hysteria"
        download("https://github.com/HyNetworks/hysteria/releases/download/"
                 f"app/v2.13.0/hysteria-linux-{arch}", hy, hy_hash)
    if not matches(caddy, caddy_hash):
        archive = work / "caddy.tgz"
        download("https://github.com/caddyserver/caddy/releases/download/"
                 f"v2.11.9/caddy_2.11.9_linux_{arch}.tar.gz", archive, archive_hash)
        run("tar", "-C", work, "-xzf", archive, "caddy")
        caddy = work / "caddy"
        if not matches(caddy, caddy_hash):
            raise ValueError("Caddy binary checksum mismatch")
    return hy, caddy


def targets():
    return [
        *(APP / name for name in PROGRAM), APP / "bin/hysteria",
        TLS / "caddy", TLS / "Caddyfile",
        *(CONF / name for name in PRIVATE), *(UNITS / name for name in TEMPLATES),
    ]


def is_current(source, target, mode):
    if not target.is_file():
        return False
    info = target.stat()
    return (info.st_uid == 0 and info.st_mode & 0o7777 == mode
            and (source == target or matches(target, checksum(source))))


def replace(source, target, mode):
    if source == target:
        if os.geteuid() == 0:
            os.chown(target, 0, 0)
        target.chmod(mode)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as out:
        temp = Path(out.name)
        try:
            with source.open("rb") as stream:
                shutil.copyfileobj(stream, out)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.replace(temp, target)
        finally:
            temp.unlink(missing_ok=True)


def prepare(work, cfg, remark):
    hy, caddy = binaries(work)
    server = cfg["SERVER_IP"]
    certificate = f"/var/lib/aimili-tls/caddy/certificates/acme-v02.api.letsencrypt.org-directory/{server}/{server}"
    for name in TEMPLATES:
        template = (SOURCE / name).read_text()
        (work / name).write_text(template.replace("CERT_PATH", certificate))
    template = (SOURCE / "Caddyfile").read_text()
    (work / "Caddyfile").write_text(template.replace("SERVER_IP", server).replace("PANEL_PORT", str(cfg["PANEL_PORT"])))
    validation = subprocess.run([caddy, "validate", "--config", work / "Caddyfile"],
                                capture_output=True, text=True, check=False)
    if validation.returncode:
        raise ValueError(f"Caddy configuration error: {validation.stderr.strip()}")
    for name in ("hy2.json", "hy2.txt", "password"):
        if (CONF / name).is_file():
            shutil.copyfile(CONF / name, work / name)
    if not (work / "password").exists():
        (work / "password").write_text(secrets.token_urlsafe(21) + "\n")
    if not (work / "password").read_bytes().strip():
        raise ValueError("Restore the empty panel password file")
    entry.configure(argparse.Namespace(data_dir=work, server=server, port=cfg["HY2_PORT"],
                                       proxy_port=cfg["PROXY_PORT"], remark=remark, sni=None))
    env = "".join(f'{key}="{value}"\n' if key == "PREFERRED_COUNTRY" else f"{key}={value}\n"
                  for key, value in cfg.items())
    (work / "instance.env").write_text(env)
    return hy, caddy, certificate


def previous_backup():
    marker = BACKUPS / "previous"
    if marker.is_file() and not marker.is_symlink():
        name = marker.read_text().strip()
        if re.fullmatch(r"[0-9]{8}T[0-9]{6}-[a-z0-9_]+", name):
            directory = BACKUPS / name
            if directory.is_dir() and directory.resolve() == directory:
                return directory
    return None


def backup():
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    BACKUPS.chmod(0o700)
    directory = Path(tempfile.mkdtemp(prefix=time.strftime("%Y%m%dT%H%M%S-"), dir=BACKUPS))
    previous = previous_backup()
    files = {}
    for path in targets():
        if path.is_file():
            dest = directory / path.relative_to("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            digest = checksum(path)
            # Share only verified executables between root-owned snapshots.
            # The live copy and all private files stay independent.
            if previous and path in (APP / "bin/hysteria", TLS / "caddy"):
                saved = previous / path.relative_to("/")
                if saved.resolve() == saved and matches(saved, digest) and saved.stat().st_mode == path.stat().st_mode:
                    with contextlib.suppress(OSError):
                        os.link(saved, dest)
            if not dest.exists():
                shutil.copy2(path, dest)
                if not matches(dest, digest):
                    raise ValueError(f"Backup verification failed: {path}")
            files[str(path)] = digest
    (directory / "files.json").write_text(json.dumps(files))
    metadata = {}
    for unit in SERVICES:
        if (UNITS / unit).exists():
            checks = ("is-enabled", "is-active")
            metadata[unit] = [subprocess.run(["systemctl", test, "--quiet", unit], check=False).returncode == 0
                              for test in checks]
    (directory / "units.json").write_text(json.dumps(metadata))
    return directory


def restore(directory):
    if directory.resolve() != directory or directory.parent != BACKUPS or not (directory / "units.json").is_file():
        raise ValueError("No previous installation backup")
    check_paths()
    units = json.loads((directory / "units.json").read_text())
    files = json.loads((directory / "files.json").read_text())
    previous_data = directory / "directory.json"
    if previous_data.exists():
        attributes = json.loads(previous_data.read_text())
        data = Path(attributes["path"])
        if data.resolve() != data or not data.is_dir():
            raise ValueError("Original data directory unavailable")
    if not isinstance(files, dict) or not files.keys() <= {str(path) for path in targets()} | {
        str(APP / name) for name in ("README.md", "CHANGELOG.md", "docs/dashboard.jpg", "docs/releasing.md")
    }:
        raise ValueError("Invalid backup file list")
    if not isinstance(units, dict) or not units.keys() <= set(SERVICES):
        raise ValueError("Invalid backup service list")
    for name, digest in files.items():
        source = directory / name.lstrip("/")
        if source.resolve() != source or not matches(source, digest):
            raise ValueError(f"Backup is incomplete: {name}")
    for name in reversed(SERVICES):
        if (UNITS / name).exists():
            subprocess.run(["systemctl", "disable", "--now", name], check=False)
    for path in targets():
        copy = directory / path.relative_to("/")
        if str(path) in files:
            replace(copy, path, copy.stat().st_mode & 0o777)
        else:
            path.unlink(missing_ok=True)
    if previous_data.exists():
        os.chown(data, attributes["uid"], attributes["gid"])
        data.chmod(attributes["mode"])
    run("systemctl", "daemon-reload")
    for name, (enabled, active) in units.items():
        if enabled:
            run("systemctl", "enable", name)
        if active:
            run("systemctl", "start", name)
    print(f"Restored RIVPN files and service states from {directory}")


def installation_files(work, hy, caddy):
    for name in PROGRAM:
        yield SOURCE / name, APP / name, 0o755 if name.endswith(".sh") else 0o644
    yield hy, APP / "bin/hysteria", 0o755
    yield caddy, TLS / "caddy", 0o755
    yield work / "Caddyfile", TLS / "Caddyfile", 0o644
    for name in PRIVATE:
        yield work / name, CONF / name, 0o600
    for name in TEMPLATES:
        yield work / name, UNITS / name, 0o644


def current_installation(cfg, files):
    data = Path(cfg["DATA_DIR"])
    if not data.is_dir() or data.stat().st_mode & 0o777 != 0o700 or not (data / ".aimili").is_file():
        return False
    if not CONF.is_dir() or CONF.stat().st_mode & 0o777 != 0o700 or CONF.stat().st_uid != 0:
        return False
    if data.stat().st_uid != pwd.getpwnam("aimili-core").pw_uid:
        return False
    if not all(is_current(*item) for item in files):
        return False
    if not healthy_stack(cfg):
        return False
    # LoadCredential snapshots are taken at service start. An administrator
    # may have edited the files on disk while the old password is still live.
    for service, name in (("web", "password"), ("web", "hy2.txt"), ("hy2", "hy2.json")):
        loaded = Path("/run/credentials", f"aimili-{service}.service", name)
        if not matches(loaded, checksum(CONF / name)):
            return False
    return all(subprocess.run(["systemctl", "is-enabled", "--quiet", name], check=False).returncode == 0
               for name in SERVICES)


def activate(files, cfg, certificate):
    for path in (APP, APP / "docs", APP / "web", APP / "bin", TLS):
        path.mkdir(mode=0o755, exist_ok=True)
        path.chmod(0o755)
    CONF.mkdir(mode=0o700, exist_ok=True)
    CONF.chmod(0o700)
    for source, target, mode in files:
        if not is_current(source, target, mode):
            replace(source, target, mode)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", *SERVICES)
    run("systemctl", "restart", *SERVICES[:3])
    print("正在检查 HTTPS 证书与服务，请保持公网 TCP 80 可达 …", flush=True)
    for _ in range(60):
        if all(Path(certificate + ext).is_file() for ext in (".crt", ".key")):
            break
        time.sleep(2)
    else:
        raise RuntimeError("Certificate unavailable. Check public TCP/80 and journalctl -u aimili-tls")
    run("systemctl", "restart", *SERVICES[3:])
    for _ in range(15):
        if healthy_stack(cfg):
            return
        time.sleep(1)
    raise RuntimeError("Service startup failed. Check the RIVPN units and certificate")


def healthy_stack(cfg):
    if any(subprocess.run(["systemctl", "is-active", "--quiet", name], check=False).returncode for name in SERVICES):
        return False
    pid = output("systemctl", "show", "-p", "MainPID", "--value", "aimili-hy2")
    if {pid} not in listeners(cfg["HY2_PORT"], True):
        return False
    ip, port = cfg["SERVER_IP"], cfg["PANEL_PORT"]
    client = ["curl", "--noproxy", "*", "-fs", "--max-time", "4", "-o", "/dev/null"]
    return (subprocess.run([*client, "http://127.0.0.1:17988/healthz"], check=False).returncode == 0
            and subprocess.run([*client, "--connect-to", f"{ip}:{port}:127.0.0.1:{port}",
                                f"https://{ip}:{port}/"], check=False).returncode == 0)


def wait_exit(cfg, started, timeout):
    waiting_since = time.monotonic()
    deadline = waiting_since + timeout
    progress_at = waiting_since + 15
    path = Path(cfg["DATA_DIR"]) / "state.json"
    while time.monotonic() < deadline:
        stage = "等待核心服务"
        with contextlib.suppress(OSError, ValueError, TypeError, KeyError):
            state = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(state, dict):
                raise TypeError("Invalid state")
            checked = state.get("checked_at") or 0
            max_age = max(90, state.get("settings", {}).get("check_seconds", 30) + 45)
            if state.get("proxy_ok") and started <= checked and 0 <= time.time() - checked < max_age:
                print(f"Verified exit {state['proxy_ip']} · {state['proxy_latency_ms']} ms")
                return True
            if state.get("busy") == "switch":
                stage = "正在验证候选出口"
            elif state.get("refreshing"):
                stage = "正在获取 VPNGate 节点目录"
            else:
                stage = "等待可用节点，核心会自动重试"
        now = time.monotonic()
        if now >= progress_at:
            print(f"[{int(now - waiting_since)}/{timeout} 秒] {stage}", flush=True)
            progress_at = now + 15
        time.sleep(max(0, min(2, deadline - now)))
    return False


def install(args):
    if args.rollback:
        latest = previous_backup()
        if latest is None:
            raise ValueError("No previous upgrade found")
        restore(latest)
        return
    old = existing_settings()
    cfg, remark = settings(args, old)
    check_host(cfg, old)
    if args.preflight:
        return
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        hy, caddy, certificate = prepare(work, cfg, remark)
        files = list(installation_files(work, hy, caddy))
        if subprocess.run(["id", "aimili-core"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode:
            run("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", "aimili-core")
        data = Path(cfg["DATA_DIR"])
        ancestor = next(parent for parent in data.parents if parent.exists())
        access = ["runuser", "-u", "aimili-core", "--", "test", "-x", ancestor]
        if subprocess.run(access, check=False).returncode:
            raise ValueError(f"aimili-core cannot traverse {ancestor}. Choose another --data-dir")
        if old and SOURCE != APP and current_installation(cfg, files):
            print("程序、配置和服务已就绪，复用正在运行的实例。")
            show_result(cfg, 0, args.wait_seconds)
            return
        previous = backup()
        if data.exists():
            info = data.stat()
            (previous / "directory.json").write_text(json.dumps({
                "path": str(data), "uid": info.st_uid, "gid": info.st_gid, "mode": info.st_mode & 0o777,
            }))
        if old:
            print(f"Upgrade backup: {previous}", flush=True)
        started = int(time.time())
        try:
            run("install", "-d", "-m700", "-o", "aimili-core", "-g", "aimili-core", data)
            if not (data / ".aimili").exists():
                (data / ".aimili").touch(exist_ok=False)
            activate(files, cfg, certificate)
            if old:
                marker = BACKUPS / "previous.tmp"
                marker.write_text(previous.name)
                marker.replace(BACKUPS / "previous")
        except (Exception, KeyboardInterrupt):
            print("Activation failed. Restoring previous installation.", file=sys.stderr)
            restore(previous)
            raise
    show_result(cfg, started, args.wait_seconds)


def show_result(cfg, started, timeout):
    print(f"管理面板 https://{cfg['SERVER_IP']}:{cfg['PANEL_PORT']}/")
    prefix = "sudo " if os.getenv("SUDO_USER") else ""
    print(f"查看密码  {prefix}cat {CONF}/password")
    print(f"客户端    在面板「客户端配置」扫码导入 Hysteria2 · UDP/{cfg['HY2_PORT']}")
    print(f"正在验证出口，最长等待 {timeout} 秒 …", flush=True)
    if not wait_exit(cfg, started, timeout):
        raise RuntimeError(f"No verified exit yet. Automatic retry is active. Run sudo bash {APP}/check.sh")


def interrupted(*_):
    raise KeyboardInterrupt


def main():
    args = arguments(sys.argv[1:])
    if os.geteuid():
        sys.exit("Run as root")
    os.umask(0o022)
    signal.signal(signal.SIGTERM, interrupted)
    with Path("/run/aimili-install.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("Another RIVPN installation is in progress")
        try:
            install(args)
        except KeyboardInterrupt:
            sys.exit("Installation interrupted")
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
            sys.exit(f"Installation failed: {exc}")


if __name__ == "__main__":
    main()
