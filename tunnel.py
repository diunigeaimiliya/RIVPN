"""One OpenVPN child and its interface-specific IPv4 routing rule."""
from __future__ import annotations

import json
import logging
import os
import queue
import shlex
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path

logger = logging.getLogger(__name__)


class Tunnel:
    def __init__(self, device: str, table: int, directory: Path,
                 on_exit: Callable[[subprocess.Popen], None] | None = None):
        self.device = device
        self.table = str(table)
        self.directory = directory
        self.on_exit = on_exit
        self.process: subprocess.Popen | None = None
        self.profile = directory / f"{device}.ovpn"
        self.owns_profile = False
        self.installed_rule = False

    def available(self) -> bool:
        if self.process or Path("/sys/class/net", self.device).exists():
            return False
        routes = subprocess.check_output(
            ["ip", "-j", "-N", "-4", "route", "show", "table", "all"], timeout=4)
        if any(str(route.get("table")) == self.table for route in json.loads(routes)):
            return False
        rules = subprocess.check_output(["ip", "-j", "-N", "-4", "rule", "show"], timeout=4)
        for rule in json.loads(rules):
            if str(rule.get("table")) == self.table and rule.get("oif") != self.device:
                return False
        return True

    @property
    def alive(self) -> bool:
        return (self.process is not None and self.process.poll() is None
                and Path("/sys/class/net", self.device).exists())

    def _rule(self, operation: str) -> None:
        subprocess.run(["ip", "-4", "rule", operation, "oif", self.device, "table", self.table],
                       capture_output=True, timeout=4, check=operation == "add")

    def start(self, profile: str) -> None:
        if self.process or Path("/sys/class/net", self.device).exists():
            raise RuntimeError(f"Device in use: {self.device}")
        self.profile.unlink(missing_ok=True)
        with self.profile.open("x", encoding="utf-8") as file:
            self.owns_profile = True
            file.write(profile)
        timeout = int(os.environ.get("OPENVPN_TEST_TIMEOUT_SECONDS", "15"))
        command = shlex.split(os.environ.get("OPENVPN_CMD", "openvpn"))
        command.extend([
            "--config", str(self.profile), "--dev", self.device, "--dev-type", "tun",
            "--route-nopull", "--route-noexec", "--pull-filter", "ignore", "ifconfig-ipv6",
            "--auth-user-pass", str(self.directory / "vpngate_auth.txt"), "--auth-nocache",
            "--connect-retry-max", "1", "--connect-timeout", str(timeout),
            "--remap-usr1", "SIGTERM",
            "--data-ciphers", "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC",
            "--data-ciphers-fallback", "AES-128-CBC", "--verb", "3",
        ])
        self.process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        text=True, errors="replace", cwd=self.directory)
        self._wait_ready(timeout)
        # A dead instance may leave a detached oif rule. Never flush a table
        # or remove another process's routes. The TUN owns its default route.
        self._rule("del")
        subprocess.run(["ip", "-4", "route", "add", "default", "dev", self.device,
                        "table", self.table], check=True, timeout=4)
        self._rule("add")
        self.installed_rule = True

    def _wait_ready(self, timeout: int) -> None:
        process = self.process
        ready = queue.SimpleQueue()

        def drain() -> None:
            # Keep draining stdout after startup. Do not copy peer-supplied
            # messages, pushed options or key material to the web log.
            initialized = False
            with process.stdout as stream:
                for line in stream:
                    if not initialized and line.rstrip().endswith("Initialization Sequence Completed"):
                        initialized = True
                        ready.put(True)
                    elif "AUTH_FAILED" in line or "Exiting due to fatal error" in line:
                        break
            if not initialized:
                ready.put(False)
            elif self.on_exit and self.process is process:
                self.on_exit(process)

        threading.Thread(target=drain, daemon=True).start()
        try:
            if not ready.get(timeout=timeout) or not self.alive:
                raise OSError("OpenVPN initialization failed")
        except queue.Empty:
            raise TimeoutError("OpenVPN timeout") from None

    def close(self) -> None:
        if self.installed_rule:
            try:
                self._rule("del")
            except (OSError, subprocess.SubprocessError) as exc:
                # The interface goes away with OpenVPN. start() also reaps
                # detached rules for this device before reusing its table.
                logger.warning("Cannot remove routing rule for %s: %s", self.device, exc)
            self.installed_rule = False
        if self.process is not None:
            process = self.process
            self.process = None
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if self.owns_profile:
            try:
                self.profile.unlink(missing_ok=True)
                self.owns_profile = False
            except OSError as exc:
                logger.warning("Cannot remove temporary profile for %s: %s", self.device, exc)
