#!/usr/bin/env bash
set -euo pipefail
[[ $EUID = 0 ]] || { echo "Run as root" >&2; exit 1; }
cd /opt/aimili-vpngate-minimal
exec 9>/run/aimili-install.lock
flock -n 9 || { echo "Installation in progress" >&2; exit 1; }
python3 -B - <<'PY'
import deploy

deploy.check_paths()
for name in reversed(deploy.SERVICES):
    if (deploy.UNITS / name).is_file():
        deploy.run("systemctl", "disable", "--now", name)
renew = deploy.UNITS / "aimili-renew.service"
if renew.is_file():
    deploy.run("systemctl", "stop", renew.name)
for unit in deploy.TEMPLATES:
    (deploy.UNITS / unit).unlink(missing_ok=True)
deploy.run("systemctl", "daemon-reload")
print("RIVPN services removed. Application files, data and credentials retained for reinstallation.")
PY
