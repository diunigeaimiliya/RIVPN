"""Validated dashboard preferences for automatic selection."""
from __future__ import annotations

import re

import catalog

NETWORKS = ("all", "residential", "business", "mobile", "hosting", "proxy")
LIMITS = {
    "check_seconds": (10, 300),
    "refresh_minutes": (5, 1440),
    "min_mbps": (0, 10000),
    "max_sessions": (0, 100000),
}


def defaults(country: str, network: str, check_seconds: int, refresh_seconds: int) -> dict:
    code = next((code for code, name in catalog.COUNTRIES.items() if name == country), country.upper())
    return {
        "country": code if re.fullmatch("[A-Z]{2}", code) else "all",
        "network": network if network in NETWORKS else "all",
        "strategy": "balanced",
        "check_seconds": min(300, max(10, check_seconds)),
        "refresh_minutes": min(1440, max(5, refresh_seconds // 60)),
        "min_mbps": 0,
        "max_sessions": 0,
        "remark": "",
    }


def validate(value: dict) -> dict:
    if not isinstance(value, dict) or set(value) != {"country", "network", "strategy", "remark", *LIMITS}:
        raise ValueError("设置项不完整，请刷新后重试")
    if not isinstance(value["country"], str) or not re.fullmatch(r"all|[A-Z]{2}", value["country"]):
        raise ValueError("请选择有效的国家或地区")
    if value["network"] not in NETWORKS or value["strategy"] not in ("balanced", "speed", "sessions"):
        raise ValueError("网络类型或选点策略无效")
    for key, (low, high) in LIMITS.items():
        if type(value[key]) is not int or not low <= value[key] <= high:
            raise ValueError(f"{key} 需要填写 {low} 至 {high} 的整数")
    remark = value["remark"]
    if not isinstance(remark, str) or len(remark) > 64 or not remark.isprintable():
        raise ValueError("客户端备注最多 64 个可打印字符")
    return dict(value, remark=remark.strip())


def matches(settings: dict, node: dict, evidence: dict) -> bool:
    if settings["country"] not in ("all", node["country_code"]):
        return False
    if node.get("speed_bps", 0) < settings["min_mbps"] * 1_000_000:
        return False
    if settings["max_sessions"] and node.get("sessions", 0) > settings["max_sessions"]:
        return False
    kind = evidence.get("network_type")
    network = settings["network"]
    if network == "residential":
        return kind == "Residential"
    if network == "business":
        return kind == "Business"
    if network == "mobile":
        return kind == "Wireless" or node.get("ip_type") == "mobile"
    if network == "hosting":
        return kind == "Hosting" or node.get("ip_type") == "hosting"
    if network == "proxy":
        return bool(evidence.get("is_vpn") or evidence.get("is_proxy") or node.get("ip_type") == "proxy")
    return network == "all"


def rank(strategy: str, node: dict) -> tuple:
    if strategy == "speed":
        return -node.get("speed_bps", 0), -node["score"]
    if strategy == "sessions":
        return node.get("sessions", 0), -node["score"]
    return node["proto"] != "udp", -node["score"]
