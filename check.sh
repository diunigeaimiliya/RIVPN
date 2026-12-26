#!/usr/bin/env bash
set -euo pipefail

[[ $EUID = 0 ]] || { echo "Run as root" >&2; exit 1; }
cd /opt/aimili-vpngate-minimal
python3 -B - <<'PY'
import json
import sys
import time
from pathlib import Path

import deploy

try:
    cfg = deploy.existing_settings()
    print(f"RIVPN v{deploy.VERSION}")
    for unit in deploy.SERVICES:
        print(f"{unit:<33} {deploy.output('systemctl', 'show', '-p', 'ActiveState', '--value', unit)}")
    if not deploy.healthy_stack(cfg):
        sys.exit("Unhealthy services, control socket, HTTPS or Hysteria 2 listener")
    state = json.loads((Path(cfg["DATA_DIR"]) / "state.json").read_text())
    print(f"Dashboard https://{cfg['SERVER_IP']}:{cfg['PANEL_PORT']}/")
    print(f"Hysteria 2 UDP/{cfg['HY2_PORT']}")
    print("Message", state.get("last_check_message"))
    age = int(time.time()) - (state.get("checked_at") or 0)
    max_age = max(120, state.get("settings", {}).get("check_seconds", 30) + 45)
    if not state.get("proxy_ok") or not 0 <= age < max_age:
        sys.exit("No recent verified exit")
    print(f"Exit {state['proxy_ip']} · {state['exit_country']} · {state['proxy_latency_ms']} ms · {age}s ago")
except (OSError, ValueError, KeyError) as exc:
    sys.exit(f"Could not check the installed instance: {exc}")
PY
