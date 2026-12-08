"""Response actions and the authorization gate (design: "Response modes").

  simulation  records what would be done; no commands are built (default)
  dry_run     builds the exact commands and checks them against the allowed scope; nothing runs
  authorized  network actions wait for admin approval, then run only if ALL five hold:
              execution enabled, target inside the lab ranges, approved by an admin,
              target not protected (loopback always is), and an executor configured.

Internal record-keeping actions (dashboard alert, admin notification, incident status)
touch no network and are carried out in every mode. Language models have no access here.
Commands are argument lists run without a shell; targets are validated IP addresses.
"""

from __future__ import annotations

import ipaddress
import subprocess  # nosec B404 - fixed argument lists, no shell, validated IP targets only
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from app.config import ResponseMode, Settings
from app.detection.scoring import in_networks, parse_networks
from app.models.enums import DecisionAction, ResponseActionType

NETWORK_ACTIONS = (ResponseActionType.BLOCK_IP, ResponseActionType.ISOLATE_DEVICE)
ALWAYS_PROTECTED = parse_networks("127.0.0.0/8,::1/128,0.0.0.0/32")
EXECUTION_TIMEOUT_SECONDS = 15


@dataclass(frozen=True)
class PlannedAction:
    action_type: ResponseActionType
    target: str
    reason: str


def plan(action: DecisionAction, entity: dict[str, Any], incident_id: int, internal: Callable[[str], bool]) -> list[PlannedAction]:
    src, dst = entity.get("source_ip"), entity.get("destination_ip")
    if action is DecisionAction.WARN:
        return [PlannedAction(ResponseActionType.GENERATE_ALERT, "dashboard", "warning raised by policy")]
    if action is DecisionAction.ESCALATE:
        return [PlannedAction(ResponseActionType.NOTIFY_ADMIN, "admins", "escalated by policy"),
                PlannedAction(ResponseActionType.UPDATE_STATUS, f"incident:{incident_id}", "status -> investigating")]
    if action is DecisionAction.INVESTIGATE:
        return [PlannedAction(ResponseActionType.UPDATE_STATUS, f"incident:{incident_id}", "status -> investigating")]
    if action is DecisionAction.RECOMMEND_BLOCK and src:
        return [PlannedAction(ResponseActionType.BLOCK_IP, src, "recommended block of the external source"),
                PlannedAction(ResponseActionType.NOTIFY_ADMIN, "admins", "a block awaits admin approval")]
    if action is DecisionAction.RECOMMEND_ISOLATION:
        host = src if src and internal(src) else dst if dst and internal(dst) else None
        if host:
            return [PlannedAction(ResponseActionType.ISOLATE_DEVICE, host, "recommended isolation of the internal host"),
                    PlannedAction(ResponseActionType.NOTIFY_ADMIN, "admins", "an isolation awaits admin approval")]
    return [PlannedAction(ResponseActionType.UPDATE_STATUS, f"incident:{incident_id}", "status -> investigating")]


def scope_problems(target: str, settings: Settings) -> list[str]:
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return ["target is not an IP address"]
    problems = []
    lab = parse_networks(settings.response_lab_cidrs)
    if not lab:
        problems.append("no lab ranges are configured (RESPONSE_LAB_CIDRS)")
    elif not in_networks(target, lab):
        problems.append("target is outside the configured lab ranges")
    if in_networks(target, ALWAYS_PROTECTED) or in_networks(target, parse_networks(settings.response_protected_targets)):
        problems.append("target is on the protected list")
    return problems


def commands(action_type: ResponseActionType, target: str, settings: Settings) -> list[list[str]]:
    container = settings.response_executor_container or "<container>"
    flag = "-6" if ":" in target else ""
    tool = "ip6tables" if flag else "iptables"
    if action_type is ResponseActionType.BLOCK_IP:
        return [["docker", "exec", container, tool, "-I", "INPUT", "-s", target, "-j", "DROP"]]
    if action_type is ResponseActionType.ISOLATE_DEVICE:
        return [["docker", "exec", container, tool, "-I", "FORWARD", "-s", target, "-j", "DROP"],
                ["docker", "exec", container, tool, "-I", "FORWARD", "-d", target, "-j", "DROP"]]
    return []


def authorization_problems(target: str, settings: Settings, approved_by_admin: bool) -> list[str]:
    """All five conditions; every failing one is listed."""
    problems = []
    if settings.response_mode is not ResponseMode.AUTHORIZED or not settings.response_execution_enabled:
        problems.append("execution is not enabled (RESPONSE_MODE=authorized and RESPONSE_EXECUTION_ENABLED=true)")
    problems += scope_problems(target, settings)
    if not approved_by_admin:
        problems.append("no admin approval")
    if settings.response_executor == "none" or not settings.response_executor_container:
        problems.append("no executor is configured (RESPONSE_EXECUTOR and RESPONSE_EXECUTOR_CONTAINER)")
    return problems


Runner = Callable[..., Any]


def execute(command_list: list[list[str]], runner: Runner = subprocess.run) -> dict[str, Any]:
    """Run each command (argument list, no shell). Stops at the first failure."""
    results = []
    for command in command_list:
        try:
            done = runner(command, capture_output=True, text=True, timeout=EXECUTION_TIMEOUT_SECONDS, check=False,
                          shell=False)  # nosec B603 - fixed program, validated arguments
        except (OSError, subprocess.SubprocessError) as error:
            results.append({"command": command, "ok": False, "error": type(error).__name__})
            return {"ok": False, "results": results}
        ok = done.returncode == 0
        results.append({"command": command, "ok": ok, "returncode": done.returncode,
                        "stderr": (done.stderr or "")[:300]})
        if not ok:
            return {"ok": False, "results": results}
    return {"ok": True, "results": results}
