"""Detection confidence and severity (design: "Detection confidence, severity and trust").

Detection confidence and severity are computed independently: severity never
depends on detection confidence, and neither depends on trust. Each comes with a
basis that says how it was produced and whether the value is provisional.
"""

from __future__ import annotations

import ipaddress
import math
from typing import Any

from app.detection.config import ConfidenceParams, DetectionConfig
from app.models.enums import AttackCategory, Severity

MAX_CONFIDENCE = 0.99
SEVERITY_ORDER = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)


def rule_confidence(x: float, threshold: float, params: ConfidenceParams) -> tuple[float, dict[str, Any]]:
    """DC = c0 + (1 - c0) * (1 - 2^(-(r - 1) / h)), r = x / threshold >= 1, clamped to [0, 0.99]."""
    if threshold <= 0:
        raise ValueError("threshold must be greater than 0")
    r = x / threshold
    if r < 1:
        raise ValueError("a rule alert needs x >= threshold")
    value = params.c0 + (1 - params.c0) * (1 - math.pow(2.0, -(r - 1) / params.h))
    value = min(max(value, 0.0), MAX_CONFIDENCE)
    return round(value, 4), {
        "method": "excess_ratio", "formula": "c0 + (1 - c0) * (1 - 2^(-(r - 1) / h))",
        "x": x, "threshold": threshold, "r": round(r, 4), "c0": params.c0, "h": params.h,
        "provisional": params.provisional,
        "note": "c0 and h are provisional defaults, not measured; fitted per rule in Phase 6",
    }


def signature_confidence(prior: float) -> tuple[float, dict[str, Any]]:
    return prior, {"method": "signature_prior", "prior": prior, "provisional": True,
                   "note": "provisional prior; replaced by the rule's measured precision in Phase 6"}


def suricata_confidence(priority: int | None, config: DetectionConfig) -> tuple[float, dict[str, Any]] | None:
    """Priority 1/2/3 -> 0.9/0.7/0.5. Returns None for a priority outside the mapping (no guessed value)."""
    if priority is None or priority not in config.suricata.priority_confidence:
        return None
    value = config.suricata.priority_confidence[priority]
    return value, {"method": "suricata_priority", "priority": priority, "mapping_version": config.suricata.version,
                   "provisional": True,
                   "note": "priority ranks importance, it is not a probability; replaced by measured precision in Phase 6"}


def parse_networks(values: str | list[str] | tuple[str, ...] | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    if not values:
        return []
    items = values.split(",") if isinstance(values, str) else list(values)
    return [ipaddress.ip_network(item.strip(), strict=False) for item in items if item.strip()]


def in_networks(address: str | None, networks: list[Any]) -> bool:
    if not address or not networks:
        return False
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip.version == net.version and ip in net for net in networks)


def severity_for(category: AttackCategory, config: DetectionConfig, *, target_ip: str | None,
                 critical_assets: list[Any], success_after_brute_force: bool = False) -> tuple[Any, dict[str, Any]]:
    base = config.severity.base[category]
    level = SEVERITY_ORDER.index(base)
    applied: list[str] = []
    if config.severity.escalations.get("critical_asset") and in_networks(target_ip, critical_assets):
        level += 1
        applied.append("target is on the critical-asset list")
    if (config.severity.escalations.get("brute_force_then_success") and category is AttackCategory.BRUTE_FORCE
            and success_after_brute_force):
        level += 1
        applied.append("successful login from the same source after the failures")
    final = SEVERITY_ORDER[min(level, len(SEVERITY_ORDER) - 1)]
    return final, {"base": base.value, "escalations": applied, "table_version": config.version,
                   "provisional": True, "not_yet_applied": ["threat-intelligence escalation (Phase 3.4)"],
                   "note": "base severities are provisional and need review; severity never uses detection confidence"}
