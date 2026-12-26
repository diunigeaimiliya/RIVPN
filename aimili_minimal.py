#!/usr/bin/env python3
"""VPNGate supervisor. Only this process may select a tunnel or change routing."""
from __future__ import annotations

import csv
import fcntl
import http.client
import json
import logging
import os
import queue
import re
import secrets
import signal
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

import catalog
import preferences
import proxy
import quality
import registry
from tunnel import Tunnel

logger = logging.getLogger("aimili")
PREFERRED_COUNTRY = os.getenv("PREFERRED_COUNTRY", "全球")
PREFERRED_IP_TYPE = os.getenv("PREFERRED_IP_TYPE", "all")
PROXY_HOST = os.getenv("PROXY_HOST", "127.0.0.1")
PROXY_PORT = int(os.getenv("PROXY_PORT", "7928"))
TUN_DEVICE = os.getenv("TUN_DEVICE", "tun0")
ROUTE_TABLE_ID = int(os.getenv("ROUTE_TABLE_ID", "100"))
DATA_DIR = Path(os.getenv("DATA_DIR", Path(__file__).with_name("data"))).resolve()
CONTROL = Path(os.getenv("CONTROL_SOCKET", DATA_DIR / "control.sock"))
INTERVAL = max(10, int(os.getenv("CHECK_INTERVAL_SECONDS", "30")))
REFRESH = max(300, int(os.getenv("REFRESH_SECONDS", "1800")))
BATCH = max(1, int(os.getenv("SCAN_BATCH_SIZE", "10")))
RECOVERY_TTL = 3600
DIRECTORY_TIMEOUT = 120


def read_state() -> dict:
    try:
        state = json.loads((DATA_DIR / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(state, dict):
        return {}
    for key in ("history", "events"):
        if not isinstance(state.get(key), list):
            state[key] = []
    state["history"] = [
        point for point in state["history"][-240:]
        if isinstance(point, list) and len(point) == 2 and isinstance(point[0], int)
        and (point[1] is None or isinstance(point[1], int))
    ]
    state["events"] = [
        {"text": event["text"][:256], "level": event["level"], "time": event["time"]}
        for event in state["events"][-80:]
        if isinstance(event, dict) and isinstance(event.get("time"), int)
        and isinstance(event.get("text"), str) and event.get("level") in ("info", "warn", "success")
    ]
    return state


def atomic_write(name: str, contents: str) -> None:
    with tempfile.NamedTemporaryFile(dir=DATA_DIR, mode="w", encoding="utf-8", delete=False) as file:
        temp = Path(file.name)
        try:
            file.write(contents)
            file.flush()
            temp.replace(DATA_DIR / name)
        finally:
            temp.unlink(missing_ok=True)


def read_preferences() -> dict:
    try:
        raw = (DATA_DIR / "preferences.json").read_text(encoding="utf-8")
        return preferences.validate(json.loads(raw))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, RecursionError):
        logger.warning("Cannot load dashboard preferences, using installation defaults")
    return preferences.defaults(PREFERRED_COUNTRY, PREFERRED_IP_TYPE, INTERVAL, REFRESH)


def recovery_candidate() -> dict | None:
    """Only reuse a private, recent profile as a candidate for a fresh probe."""
    try:
        descriptor = os.open(DATA_DIR / "last_good.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, encoding="utf-8") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                return None
            if info.st_size > 128 * 1024:
                return None
            cached = json.load(file)
        if not 0 <= time.time() - cached["verified_at"] < RECOVERY_TTL:
            return None
        node = catalog.validated_candidate(cached["node"])
        if node["id"] == cached["node"]["id"]:
            return node
    except (OSError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        pass
    return None


def verify_exit(node: dict, address: tuple) -> dict:
    result = proxy.probe_exit(*address)
    if result["exit_country"] != node["country_code"] or result["proxy_ip"] != node["ip"]:
        raise ValueError("出口与候选 IP 或地区不符")
    return result


class Control(socketserver.StreamRequestHandler):
    timeout = 2

    def handle(self):
        try:
            request = json.loads(self.rfile.readline(4097))
            response = self.server.manager.request(
                request["action"], request.get("id", ""), request.get("if_revision"), request.get("settings")
            )
            self.wfile.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode() + b"\n")
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return


class Manager:
    def __init__(self, gateway):
        self.gateway = gateway
        self.commands = queue.SimpleQueue()
        self.slots = [Tunnel(TUN_DEVICE, ROUTE_TABLE_ID, DATA_DIR, self.tunnel_exited),
                      Tunnel(TUN_DEVICE + "b", ROUTE_TABLE_ID + 10000, DATA_DIR, self.tunnel_exited)]
        self.tunnel = None
        self.active = None
        self.settings = read_preferences()
        self.lookup = quality.Lookup(DATA_DIR / "quality.json")
        self.evidence = self.lookup.cached()
        self.quality_worker = None
        self.quality_due = True
        recovery = recovery_candidate()
        if recovery and not self.preferred(recovery):
            recovery = None
        self.nodes = [recovery] if recovery else []
        self.lock = threading.Lock()
        self.pending = None
        self.worker = None
        self.allocations = None
        self.registry_at = 0
        self.refresh_at = self.check_at = 0
        self.backoff = 30
        self.attempts = 0
        self.saved = {}
        self.cached_id = ""
        self.cache_until = 0
        previous = read_state()
        self.last_good = recovery["id"] if recovery else previous.get("active_openvpn_node_id", "")
        self.state = {
            "settings": self.settings, "settings_revision": secrets.token_hex(8),
            "server": os.getenv("SERVER_IP", ""), "port": int(os.getenv("HY2_PORT", "9990")),
            "local_proxy": f"{PROXY_HOST}:{PROXY_PORT}", "busy": "", "target": "",
            "action_id": "", "last_action": None, "refreshing": False,
            "proxy_ok": False, "proxy_ip": "", "proxy_latency_ms": None,
            "active_openvpn_node_id": "", "connected_at": None, "checked_at": None,
            "refreshed_at": None, "mode": "auto", "last_check_message": "正在启动",
            "history": previous.get("history", []), "events": previous.get("events", []),
        }
        pending = previous.get("action_id")
        if isinstance(pending, str) and re.fullmatch("[0-9a-f]{16}", pending):
            self.state["last_action"] = {"id": pending, "ok": False, "message": "服务已重启，请重新操作"}
        self.publish()

    def evidence_for(self, node):
        row = self.evidence.get(node["ip"])
        if row and 0 <= time.time() - row["quality_at"] < quality.DAY:
            return row
        return {}

    def preferred(self, node):
        return preferences.matches(self.settings, node, self.evidence_for(node))

    def tunnel_exited(self, process) -> None:
        # A terminated child should wake the manager before the next health check.
        self.commands.put(("exit", None, process))

    def request(self, action: str, node_id: str = "", if_revision: str | None = None, settings=None) -> dict:
        """Queue one user action. Status reflects the accepted request immediately."""
        with self.lock:
            if action == "status":
                if if_revision == self.revision:
                    return {"not_modified": True, "revision": self.revision}
                if self.pending:
                    name, target, ticket = self.pending
                    return dict(self.snapshot, busy=name, target=target, action_id=ticket, revision=self.revision)
                return dict(self.snapshot, revision=self.revision)
            if action == "remark":
                return {"remark": self.snapshot["settings"]["remark"]}
            if action not in ("check", "refresh", "auto", "switch", "settings", "reselect", "inspect"):
                return {"error": "操作无效"}
            if action in ("switch", "inspect") and not any(n["id"] == node_id for n in self.snapshot["nodes"]):
                return {"error": "节点已更新，请重新选择"}
            if action == "settings":
                if if_revision != self.snapshot["settings_revision"]:
                    return {"error": "设置已在其他窗口更新，请刷新后重试"}
                try:
                    settings = preferences.validate(settings)
                except ValueError as exc:
                    return {"error": str(exc)}
            if self.pending or self.snapshot["busy"]:
                return {"error": "已有任务运行中，请稍后重试"}
            ticket = secrets.token_hex(8)
            self.pending = (action, node_id, ticket)
            self.revision = secrets.token_hex(8)
            self.commands.put((action, settings if action == "settings" else node_id, ticket))
            return {"ok": True, "action_id": ticket}

    def _save(self, name, data):
        if self.saved.get(name) == data:
            return
        try:
            atomic_write(name, json.dumps(data, ensure_ascii=False, separators=(",", ":")))
            self.saved[name] = data
        except (OSError, UnicodeError) as exc:
            logger.warning("Cannot save %s: %s", name, exc)

    def publish(self, message="", level="info", **updates):
        self.state.update(updates)
        region = self.settings["country"]
        fallback = "全球" if region == "all" else catalog.COUNTRIES.get(region, region)
        self.state["country"] = self.active["country"] if self.active else fallback
        self.state["ip_type"] = self.settings["network"]
        if message:
            logger.info("%s", message)
            self.state["last_check_message"] = message
            events = self.state["events"] + [{"time": int(time.time()), "text": message, "level": level}]
            self.state["events"] = events[-80:]
        public = []
        allocations = self.allocations if time.monotonic() < self.registry_at else None
        for node in self.nodes:
            item = {key: value for key, value in node.items() if key != "config_text"}
            item["active"] = node is self.active
            if item.get("ip_type") == "residential":
                item["ip_type"] = "ordinary"
            item.update(self.evidence_for(node))
            registry.annotate(item, allocations)
            if item.get("network_country") and item["network_country"] != item["country_code"]:
                item["nativeness"] = "mismatch"
            public.append(item)
        eligible = [n["id"] for n in self.nodes if self.preferred(n)]
        self._save("nodes.json", public)
        self._save("state.json", self.state.copy())
        with self.lock:
            self.snapshot = dict(self.state, nodes=public, eligible=eligible)
            self.revision = secrets.token_hex(8)
            if "last_action" in updates:
                self.pending = None

    def _fetch_registry(self):
        # This optional report must never hold up directory updates or tunnel checks.
        try:
            table, lifetime = registry.load(DATA_DIR / "rir.gz")
        except (OSError, EOFError, ValueError, http.client.HTTPException, zlib.error) as exc:
            logger.warning("NRO report unavailable (%s)", type(exc).__name__)
            table, lifetime = None, 1800
        self.commands.put(("registry", table, time.monotonic() + lifetime))

    def _fetch_quality(self, ips):
        try:
            self.lookup.update(ips)
        finally:
            self.commands.put(("quality", None, None))

    def refresh_quality(self):
        if not self.quality_due or not self.nodes or (self.quality_worker and self.quality_worker.is_alive()):
            return
        self.quality_due = False
        # Check the exit first, then spread the limited anonymous quota across countries.
        ordered = sorted(self.nodes, key=lambda n: (
            n is not self.active, n["country_code"] != self.settings["country"],
            n.get("ip_type") not in ("residential", "ordinary"), -n["score"],
        ))
        first = {}
        for node in ordered:
            first.setdefault(node["country_code"], node["ip"])
        ips = list(first.values()) + [node["ip"] for node in ordered]
        self.quality_worker = threading.Thread(target=self._fetch_quality, args=(ips,), name="quality", daemon=True)
        self.quality_worker.start()

    def _fetch(self, deadline, active_ip=""):
        # Network access never takes the supervisor lock or changes live nodes.
        extra = {"ip": active_ip} if active_ip else {}
        try:
            nodes = catalog.fetch_candidates(country=None)
            if time.monotonic() >= deadline:
                raise TimeoutError("Directory timeout")
            # A connected relay can leave the public list without disconnecting.
            catalog.enrich_ip_info(nodes + [extra] if extra else nodes, DATA_DIR / "ip_cache.json")
        except (OSError, EOFError, ValueError, RuntimeError, http.client.HTTPException, csv.Error, zlib.error) as exc:
            logger.warning("Directory unavailable (%s)", type(exc).__name__)
            nodes = None
        except Exception:
            # Always send a completion to the supervisor if a parser fails unexpectedly.
            logger.exception("Unexpected directory failure")
            nodes = None
        # A concurrent tunnel handshake may delay event handling. Enforce
        # the download deadline at completion, not at queue dispatch.
        if time.monotonic() >= deadline:
            nodes = None
        result = (nodes, extra) if nodes else None
        self.commands.put(("directory", result, threading.current_thread()))

    def refresh(self):
        if self.state["refreshing"]:
            return  # A manual request can join a scheduled refresh.
        if self.worker and self.worker.is_alive():
            # A socket timeout applies per read. Never accumulate stuck workers.
            self.finish_refresh(None)
            return
        self.refresh_at = time.monotonic() + DIRECTORY_TIMEOUT
        active_ip = self.active["ip"] if self.active else ""
        self.worker = threading.Thread(target=self._fetch, args=(self.refresh_at, active_ip), name="directory", daemon=True)
        try:
            self.worker.start()
        except RuntimeError:
            self.finish_refresh(None)
            return
        busy = "refresh" if not self.nodes or self.state["action_id"] else ""
        self.publish("正在更新 VPNGate 节点库", busy=busy, refreshing=True)

    def finish_refresh(self, result):
        self.state.update(refreshing=False, busy="", target="")
        nodes, extra = result or ([], {})
        if nodes:
            self.merge_directory(nodes, extra)
            self.quality_due = True
            count = sum(self.preferred(n) for n in self.nodes)
            message = f"全球节点池已更新，共 {len(self.nodes)} 个节点，{count} 个符合偏好"
            self.state["refreshed_at"] = int(time.time())
            self.refresh_at = time.monotonic() + self.settings["refresh_minutes"] * 60
            self.backoff = 30
            if not self.active:
                self.check_at = 0
            level = "info"
        else:
            message = f"节点库更新失败，{self.backoff} 秒后重试"
            self.refresh_at = time.monotonic() + self.backoff
            self.backoff = min(300, self.backoff * 2)
            level = "warn"
        if self.state["action_id"]:
            self.finish_action(bool(nodes), message, level)
        else:
            self.publish(message, level)

    def merge_directory(self, nodes, extra=None):
        known = {n["id"]: n for n in self.nodes}
        for node in nodes:
            old = known.get(node["id"])
            if old:
                node.update(
                    probe_status=old.get("probe_status", "not_checked"),
                    latency_ms=old.get("latency_ms", 0),
                    failed_at=old.get("failed_at", 0),
                    probed_at=old.get("probed_at", 0),
                )
        # A healthy public relay can rotate off the directory between updates.
        if self.active:
            live = next((n for n in nodes if n["id"] == self.active["id"]), None)
            if live:
                # Only cache the actual profile that passed the exit check.
                live["config_text"] = self.active["config_text"]
                self.active = live
            else:
                if extra and self.active["ip"] == extra["ip"]:
                    self.active.update(extra)
                nodes = [self.active] + nodes
        nodes.sort(key=lambda n: (not self.preferred(n), preferences.rank(self.settings["strategy"], n)))
        self.nodes = nodes

    def record(self, result: dict, message=""):
        now = int(time.time())
        self.active.update(probe_status="available", probed_at=now, latency_ms=result["proxy_latency_ms"], failed_at=0)
        point = [now, result["proxy_latency_ms"]]
        self.publish(message, "success", **result, proxy_ok=True, checked_at=now,
                     history=(self.state["history"] + [point])[-240:])
        if self.cached_id != self.active["id"] or now >= self.cache_until:
            try:
                atomic_write("last_good.json", json.dumps({"verified_at": now, "node": self.active}))
                self.cached_id = self.active["id"]
                self.cache_until = now + 600
            except OSError as exc:
                logger.warning("Cannot save recovery profile: %s", exc)

    def trial(self, node: dict):
        """Return ownership of a verified spare tunnel, or close it on every failure."""
        slot = next((s for s in self.slots if s is not self.tunnel and s.available()), None)
        if not slot:
            raise RuntimeError("Both tunnel devices or routing tables are in use")
        try:
            slot.start(node["config_text"])
            test = proxy.start_proxy(PROXY_HOST, 0, slot.device)
            try:
                result = verify_exit(node, test.server_address)
            finally:
                test.close()
            if not slot.alive:
                raise OSError("Tunnel closed during probe")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            slot.close()
            logger.warning("Candidate failed: %s", exc)
            now = time.time()
            node.update(probe_status="unavailable", latency_ms=0, failed_at=now, probed_at=int(now))
            self.publish(f"{node['ip']} 连接或出口验证失败", "warn")
            return None
        except Exception:
            slot.close()
            raise
        return slot, result

    def switch(self, node: dict, mode: str) -> bool:
        if node is self.active:
            self.state["mode"] = mode
            return self.check(True)
        self.publish(f"正在验证 {node['ip']}", busy="switch", target=node["id"])
        verified = self.trial(node)
        if not verified:
            return False
        slot, result = verified

        previous = self.tunnel
        self.gateway.device = slot.device
        self.active, self.tunnel = node, slot
        self.attempts = 0
        self.last_good = node["id"]
        self.quality_due = True
        self.state.update(active_openvpn_node_id=node["id"], mode=mode, connected_at=int(time.time()))
        if previous:
            previous.close()
        self.record(result, f"已连接 {node['ip']}，HTTPS 出口验证通过")
        return True

    def ranked_candidates(self, automatic=True):
        now = time.time()
        interval = self.settings["check_seconds"]
        strategy = self.settings["strategy"]
        candidates = [
            node for node in self.nodes
            if self.preferred(node) and node is not self.active and node.get("failed_at", 0) <= now - interval
        ]
        return sorted(candidates, key=lambda n: (
            n.get("failed_at", 0), automatic and n["id"] != self.last_good, preferences.rank(strategy, n)
        ))

    def select(self) -> bool:
        # Try one candidate per iteration so pending directory results and
        # control requests can be handled between OpenVPN handshakes.
        candidates = self.ranked_candidates()
        if not candidates:
            self.attempts = 0
            return False
        if self.switch(candidates[0], "auto"):
            return True
        self.attempts += 1
        if self.attempts >= BATCH or len(candidates) == 1:
            self.attempts = 0
            self.publish("本轮未找到可用出口，稍后自动重试", "warn")
            if not self.state["refreshing"] and self.backoff == 30:
                self.refresh_at = min(self.refresh_at, time.monotonic() + 60)
        return False

    def check(self, manual: bool) -> bool:
        for attempt in range(2):
            if not self.tunnel.alive:
                break
            try:
                result = verify_exit(self.active, self.gateway.server_address)
            except ValueError:
                break
            except OSError:
                if not attempt:
                    self.publish("出口探测超时，正在复测", "warn", busy="check")
                continue
            self.record(result, "手动检测通过" if manual else "")
            return True
        self.gateway.device = None
        self.tunnel.close()
        self.active.update(probe_status="unavailable", latency_ms=0, failed_at=time.time(), probed_at=int(time.time()))
        self.active = self.tunnel = None
        now = int(time.time())
        self.publish("当前出口不可用，正在自动重选", "warn", proxy_ok=False, proxy_ip="",
                     proxy_latency_ms=None, active_openvpn_node_id="", checked_at=now,
                     connected_at=None, exit_country="", mode="auto", busy="auto",
                     history=(self.state["history"] + [[now, None]])[-240:])
        return False

    def finish_action(self, ok: bool, message: str, level: str = ""):
        result = {"id": self.state["action_id"], "ok": ok, "message": message}
        self.publish(message if level else "", level, busy="", target="", action_id="", last_action=result)

    def save_preferences(self, settings: dict):
        try:
            atomic_write("preferences.json", json.dumps(settings, ensure_ascii=False))
        except OSError:
            self.finish_action(False, "设置保存失败，请检查数据目录权限和磁盘空间", "warn")
            return
        self.settings = settings
        self.state.update(settings=settings, settings_revision=secrets.token_hex(8))
        now = time.monotonic()
        if not self.state["refreshing"] and self.state["refreshed_at"]:
            age = max(0, time.time() - self.state["refreshed_at"])
            self.refresh_at = now + max(0, settings["refresh_minutes"] * 60 - age)
        self.check_at = min(self.check_at, now + settings["check_seconds"]) if self.active else 0
        self.quality_due = True
        self.finish_action(True, "偏好已保存，自动选点时生效", "success")

    def inspect(self, node: dict):
        """Test the selected route in isolation. Only switch() promotes a trial tunnel."""
        try:
            self.evidence = self.lookup.update([node["ip"]], manual=True)
            label = "网络类型已更新" if self.evidence_for(node).get("network_type") else "未返回网络类型"
        except ValueError as exc:
            label = str(exc)
        self.publish(f"正在实测 {node['ip']} 的 HTTPS 出口")
        if node is self.active:
            ok = self.check(True)
        else:
            verified = self.trial(node)
            ok = bool(verified)
            if verified:
                slot, result = verified
                slot.close()
                node.update(probe_status="available", probed_at=int(time.time()),
                            latency_ms=result["proxy_latency_ms"], failed_at=0)
        outcome = "出口核验通过" if ok else "出口核验失败"
        self.finish_action(ok, f"{node['ip']} {outcome}，{label}", "success" if ok else "warn")
        if not self.active:
            self.check_at = 0

    def reselect(self):
        candidates = self.ranked_candidates(automatic=False)
        if not candidates:
            self.finish_action(False, "暂无其他符合当前偏好的候选节点", "warn")
            return
        for node in candidates[:3]:
            if self.switch(node, "auto"):
                self.check_at = time.monotonic() + self.settings["check_seconds"]
                self.finish_action(True, self.state["last_check_message"])
                return
        self.finish_action(False, "本轮候选均未通过出口验证", "warn")

    def handle_action(self, action: str, node_id: str, ticket: str):
        self.publish(busy=action, target=node_id if isinstance(node_id, str) else "", action_id=ticket)
        if action == "settings":
            self.save_preferences(node_id)
            return
        if action == "reselect":
            self.reselect()
            return
        if action == "refresh":
            self.refresh()
            return
        if action in ("switch", "inspect"):
            node = next((n for n in self.nodes if n["id"] == node_id), None)
            if not node:
                self.finish_action(False, "节点已下线，请重新选择", "warn")
                return
            if action == "inspect":
                self.inspect(node)
                return
            ok = self.switch(node, "manual")
        elif action == "check":
            if not self.active:
                self.finish_action(False, "当前没有已连接的出口", "warn")
                return
            ok = self.check(True)
        else:
            self.publish("已启用自动选点", mode="auto")
            ok = True
        self.finish_action(ok, self.state["last_check_message"])
        if not self.active:
            self.check_at = 0
        elif ok and action != "auto":
            self.check_at = time.monotonic() + self.settings["check_seconds"]

    def step(self):
        delay = max(0, min(self.refresh_at, self.check_at) - time.monotonic())
        try:
            action, payload, ticket = self.commands.get(timeout=delay)
        except queue.Empty:
            action = ""
        if action == "directory":
            if ticket is self.worker and self.state["refreshing"]:
                self.finish_refresh(payload)
        elif action == "registry":
            self.allocations = payload
            self.registry_at = ticket
            self.publish()
        elif action == "quality":
            current = self.lookup.cached()
            if current != self.evidence:
                self.evidence = current
                if not self.active:
                    self.check_at = 0
                self.publish()
        elif action == "exit":
            # A staging probe or previous tunnel may exit after a handoff.
            if self.tunnel and self.tunnel.process is ticket:
                self.check_at = 0
        elif action:
            try:
                self.handle_action(action, payload, ticket)
            except Exception:
                # Only fail the command that raised. An unrelated automatic
                # probe cannot complete a manual refresh still in flight.
                self.finish_action(False, "操作异常，请稍后重试")
                raise

        if self.pending and not self.state["action_id"]:
            return
        if time.monotonic() >= self.refresh_at:
            if self.state["refreshing"]:
                self.finish_refresh(None)
            else:
                self.refresh()
        if time.monotonic() < self.check_at:
            return
        if self.active:
            self.check(False)
        if not self.active and self.nodes:
            if self.pending and not self.state["action_id"]:
                return
            self.select()
        self.check_at = time.monotonic() + (0 if self.attempts else self.settings["check_seconds"])
        busy = "refresh" if self.state["refreshing"] and (not self.nodes or self.state["action_id"]) else ""
        if self.state["busy"] != busy or self.state["target"]:
            self.publish(busy=busy, target="")

    def run(self):
        while True:
            try:
                if time.monotonic() >= self.registry_at:
                    self.allocations = None
                    self.registry_at = time.monotonic() + 1800
                    threading.Thread(target=self._fetch_registry, name="rir", daemon=True).start()
                    self.registry_at = float("inf")  # The worker queues its next refresh time.
                self.refresh_quality()
                self.step()
            except Exception:
                logger.exception("Supervisor error")
                self.publish("运行异常，稍后重试", "warn", busy="", target="")
                self.check_at = time.monotonic() + self.settings["check_seconds"]


def main():
    if "--print-config" in sys.argv:
        names = ("PREFERRED_COUNTRY", "PREFERRED_IP_TYPE", "PREFERRED_QUALITY", "PROXY_HOST",
                 "PROXY_PORT", "TUN_DEVICE", "ROUTE_TABLE_ID", "DATA_DIR")
        print(json.dumps({key: globals()[key] for key in names}, ensure_ascii=False, default=str, indent=2))
        return
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,13}", TUN_DEVICE) or not 1 <= ROUTE_TABLE_ID <= 251:
        raise ValueError("Invalid tunnel name or routing table")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    os.umask(0o077)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with (DATA_DIR / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        user = os.getenv("OPENVPN_AUTH_USER", "vpn")
        password = os.getenv("OPENVPN_AUTH_PASS", "vpn")
        atomic_write("vpngate_auth.txt", f"{user}\n{password}\n")
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        gateway = proxy.start_proxy(PROXY_HOST, PROXY_PORT, None)
        manager = Manager(gateway)
        os.environ.pop("PROXYCHECK_API_KEY", None)
        CONTROL.unlink(missing_ok=True)
        try:
            with socketserver.UnixStreamServer(str(CONTROL), Control) as control:
                control.manager = manager
                CONTROL.chmod(0o660)
                threading.Thread(target=control.serve_forever, daemon=True).start()
                manager.run()
        finally:
            gateway.close()
            for slot in manager.slots:
                slot.close()
            CONTROL.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
