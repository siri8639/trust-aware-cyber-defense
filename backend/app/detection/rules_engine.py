"""Rule-based detection and Suricata alert import (design: "Rule-based detection", "Suricata alerts").

Windowed rules (port scan, brute force, DoS, DDoS) slide a time window over each
entity's events and report the peak window: one alert per entity per rule per run,
raised only when the peak measurement x reaches the threshold. Each sensor
(`source_name`) is measured on its own, so one sensor's copy of the traffic never
inflates another's count; the same traffic seen by two sensors gives two alerts that
share evidence roots, which the trust phase counts once.

Events without an original timestamp cannot be placed in a window. They are left
out of windowed rules and counted in the run report, never given a guessed time.
Signature rules (SQL injection in URIs) and Suricata import do not need a window.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import unquote_plus, urlsplit

from app.detection.config import DetectionConfig, WindowRule
from app.detection.scoring import rule_confidence, severity_for, signature_confidence, suricata_confidence
from app.models.enums import AttackCategory, DetectionMethod
from app.schemas.alerts import AlertCandidate, AlertEntity

RULE_DETECTOR = "rule_engine"
SURICATA_DETECTOR = "suricata"
# Records that report on traffic rather than being traffic: never counted as connections.
NOT_CONNECTIONS = {"suricata.alert", "suricata.anomaly", "suricata.stats", "zeek.notice"}
PORT_SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 80: "http", 443: "https", 8080: "http", 8443: "https"}


@dataclass(frozen=True, slots=True)
class EventRecord:
    id: int
    event_type: str
    source_name: str
    timestamp: datetime | None
    source_ip: str | None
    source_port: int | None
    destination_ip: str | None
    destination_port: int | None
    protocol: str | None
    metadata: dict[str, Any]
    root: str
    event_hash: str = ""

    @property
    def ts(self) -> float:
        if self.timestamp is None:  # windowed rules filter these out first
            raise ValueError("event has no timestamp")
        return self.timestamp.timestamp()


@dataclass
class RuleContext:
    config: DetectionConfig
    critical_assets: list[Any] = field(default_factory=list)


# --- Shared helpers ----------------------------------------------------------------------


def _service(record: EventRecord) -> str:
    named = record.metadata.get("service")
    if isinstance(named, str) and named.strip() and named != "-":
        return named.strip().lower()[:30]
    if record.event_type.startswith("zeek.") and record.event_type[5:] in ("ssh", "ftp", "http"):
        return record.event_type[5:]
    if record.event_type == "suricata.http":
        return "http"
    return PORT_SERVICES.get(record.destination_port or -1, f"port-{record.destination_port}")


def _windowed(records: Iterable[EventRecord], key: Callable[[EventRecord], tuple | None]) -> dict[tuple, list[EventRecord]]:
    groups: dict[tuple, list[EventRecord]] = defaultdict(list)
    for record in records:
        if record.timestamp is None:
            continue
        k = key(record)
        if k is not None:
            groups[k].append(record)
    for items in groups.values():
        items.sort(key=lambda r: (r.ts, r.id))
    return groups


def _peak(items: Sequence[EventRecord], window: float, add: Callable[[EventRecord], None],
          remove: Callable[[EventRecord], None], measure: Callable[[], float]) -> tuple[float, int, int]:
    """Two-pointer sliding window; returns (peak x, left, right) with the earliest peak."""
    best, best_left, best_right, left = 0.0, 0, -1, 0
    for right, record in enumerate(items):
        add(record)
        while record.ts - items[left].ts > window:
            remove(items[left])
            left += 1
        x = measure()
        if x > best:
            best, best_left, best_right = x, left, right
    return best, best_left, best_right


def _window_alert(ctx: RuleContext, rule_id: str, rule: WindowRule, x: float, evidence: Sequence[EventRecord],
                  entity: AlertEntity, source_name: str, *, success_after: bool = False,
                  extra: dict[str, Any] | None = None) -> AlertCandidate:
    confidence, basis = rule_confidence(x, rule.threshold, ctx.config.confidence)
    severity, severity_basis = severity_for(rule.category, ctx.config, target_ip=entity.destination_ip,
                                            critical_assets=ctx.critical_assets,
                                            success_after_brute_force=success_after)
    roots = {r.root for r in evidence}
    return AlertCandidate(
        category=rule.category, detection_confidence=confidence, confidence_basis=basis, severity=severity,
        severity_basis=severity_basis, method=DetectionMethod.RULE, detection_source=source_name,
        detector_id=RULE_DETECTOR, detector_version=ctx.config.version, rule_id=rule_id, rule_version=rule.version,
        entity=entity, window_start=evidence[0].timestamp, window_end=evidence[-1].timestamp,
        measurement={"x": x, "threshold": rule.threshold, "window_seconds": rule.window_seconds,
                     "description": rule.measurement, "rule_file_sha256": ctx.config.file_sha256, **(extra or {})},
        event_ids=[r.id for r in evidence], event_count=len(evidence),
        evidence_root_ids=list(roots), evidence_root_count=len(roots))


# --- Windowed rules ----------------------------------------------------------------------


def detect_port_scan(records: Sequence[EventRecord], ctx: RuleContext) -> list[AlertCandidate]:
    rule = ctx.config.rules.port_scan
    groups = _windowed(records, lambda r: (r.source_name, r.source_ip, r.destination_ip)
                       if r.source_ip and r.destination_ip and r.destination_port is not None else None)
    alerts = []
    for (source_name, src, dst), items in groups.items():
        ports: Counter[int] = Counter()

        def add(r: EventRecord) -> None:
            ports[r.destination_port] += 1  # type: ignore[index]

        def remove(r: EventRecord) -> None:
            ports[r.destination_port] -= 1  # type: ignore[index]
            if not ports[r.destination_port]:  # type: ignore[index]
                del ports[r.destination_port]  # type: ignore[arg-type]

        x, left, right = _peak(items, rule.window_seconds, add, remove, lambda: len(ports))
        if x >= rule.threshold:
            window = items[left:right + 1]
            alerts.append(_window_alert(ctx, "port_scan", rule, x, window,
                                        AlertEntity(source_ip=src, destination_ip=dst), source_name,
                                        extra={"ports": sorted({r.destination_port for r in window})[:200]}))
    return alerts


def _login_path(url: str | None, keywords: tuple[str, ...]) -> bool:
    if not url:
        return False
    path = urlsplit(url).path.lower()
    return any(k in path for k in keywords)


def _failures(record: EventRecord, rule: Any) -> int:
    """Failed logins recorded in one event (0 when the event says nothing about a login)."""
    meta, kind = record.metadata, record.event_type
    if kind == "zeek.ssh":
        success = meta.get("auth_success")
        attempts = meta.get("auth_attempts")
        if success is None:
            return 0  # outcome unknown: not counted
        if isinstance(attempts, int) and attempts > 0:
            return attempts - (1 if success else 0)
        return 0 if success else 1
    if kind == "zeek.ftp":
        return 1 if str(meta.get("command", "")).upper() == "PASS" and meta.get("reply_code") == 530 else 0
    if kind in ("zeek.http", "suricata.http"):
        status = meta.get("status_code", meta.get("status"))
        url = meta.get("uri", meta.get("url"))
        return 1 if status in rule.web_failure_status and _login_path(url, rule.web_login_paths) else 0
    return 1 if kind.lower() in rule.failure_event_types else 0


def _is_success(record: EventRecord, rule: Any) -> bool:
    meta, kind = record.metadata, record.event_type
    if kind == "zeek.ssh":
        return meta.get("auth_success") is True
    if kind == "zeek.ftp":
        return str(meta.get("command", "")).upper() == "PASS" and meta.get("reply_code") == 230
    return kind.lower() in rule.success_event_types


def detect_brute_force(records: Sequence[EventRecord], ctx: RuleContext) -> list[AlertCandidate]:
    rule = ctx.config.rules.brute_force
    weights = {r.id: _failures(r, rule) for r in records}
    groups = _windowed(records, lambda r: (r.source_name, r.source_ip, r.destination_ip, _service(r))
                       if weights[r.id] > 0 and r.source_ip and r.destination_ip else None)
    successes = [r for r in records if r.source_ip and r.destination_ip and _is_success(r, rule)]
    alerts = []
    for (source_name, src, dst, service), items in groups.items():
        total = [0]

        def add(r: EventRecord) -> None:
            total[0] += weights[r.id]

        def remove(r: EventRecord) -> None:
            total[0] -= weights[r.id]

        x, left, right = _peak(items, rule.window_seconds, add, remove, lambda: total[0])
        if x < rule.threshold:
            continue
        window = items[left:right + 1]
        start = window[0].timestamp
        # Only successes with a known time at or after the first failure count (an untimed success proves nothing).
        later = [s for s in successes if s.source_ip == src and s.destination_ip == dst and _service(s) == service
                 and s.timestamp is not None and s.timestamp >= start]  # type: ignore[operator]
        window_ids = {w.id for w in window}
        evidence = window + [s for s in later if s.id not in window_ids][:10]
        evidence.sort(key=lambda r: (r.ts, r.id))
        ports = {r.destination_port for r in window if r.destination_port is not None}
        alerts.append(_window_alert(
            ctx, "brute_force", rule, x, evidence,
            AlertEntity(source_ip=src, destination_ip=dst, service=service,
                        destination_port=ports.pop() if len(ports) == 1 else None),
            source_name, success_after=bool(later),
            extra={"failed_logins": x, "successful_logins_after": len(later),
                   "success_event_ids": sorted(s.id for s in later)[:20]}))
    return alerts


def _connection_key(r: EventRecord) -> bool:
    return (r.event_type not in NOT_CONNECTIONS and r.source_ip is not None and r.destination_ip is not None
            and r.destination_port is not None)


def detect_dos(records: Sequence[EventRecord], ctx: RuleContext) -> list[AlertCandidate]:
    rule = ctx.config.rules.dos
    groups = _windowed(records, lambda r: (r.source_name, r.source_ip, r.destination_ip, r.destination_port)
                       if _connection_key(r) else None)
    alerts = []
    for (source_name, src, dst, port), items in groups.items():
        if len({r.root for r in items}) < rule.threshold:
            continue  # cannot reach the threshold
        roots: Counter[str] = Counter()

        def add(r: EventRecord) -> None:
            roots[r.root] += 1

        def remove(r: EventRecord) -> None:
            roots[r.root] -= 1
            if not roots[r.root]:
                del roots[r.root]

        x, left, right = _peak(items, rule.window_seconds, add, remove, lambda: len(roots))
        if x >= rule.threshold:
            alerts.append(_window_alert(ctx, "dos", rule, x, items[left:right + 1],
                                        AlertEntity(source_ip=src, destination_ip=dst, destination_port=port),
                                        source_name, extra={"connections": x}))
    return alerts


def detect_ddos(records: Sequence[EventRecord], ctx: RuleContext) -> list[AlertCandidate]:
    rule = ctx.config.rules.ddos
    per_source = rule.per_source_threshold
    groups = _windowed(records, lambda r: (r.source_name, r.destination_ip, r.destination_port)
                       if _connection_key(r) else None)
    alerts = []
    for (source_name, dst, port), items in groups.items():
        if len({r.source_ip for r in items}) < rule.threshold:
            continue
        roots: Counter[tuple[str, str]] = Counter()
        distinct: Counter[str] = Counter()
        over = [0]

        def add(r: EventRecord) -> None:
            key = (r.source_ip, r.root)
            roots[key] += 1  # type: ignore[index]
            if roots[key] == 1:  # type: ignore[index]
                distinct[r.source_ip] += 1  # type: ignore[index]
                if distinct[r.source_ip] == per_source:  # type: ignore[index]
                    over[0] += 1

        def remove(r: EventRecord) -> None:
            key = (r.source_ip, r.root)
            roots[key] -= 1  # type: ignore[index]
            if roots[key] == 0:  # type: ignore[index]
                del roots[key]  # type: ignore[arg-type]
                if distinct[r.source_ip] == per_source:  # type: ignore[index]
                    over[0] -= 1
                distinct[r.source_ip] -= 1  # type: ignore[index]

        x, left, right = _peak(items, rule.window_seconds, add, remove, lambda: over[0])
        if x < rule.threshold:
            continue
        window = items[left:right + 1]
        counts = Counter(r.source_ip for r in {(r.source_ip, r.root): r for r in window}.values())
        attackers = {ip for ip, n in counts.items() if n >= per_source}
        evidence = [r for r in window if r.source_ip in attackers]
        alerts.append(_window_alert(ctx, "ddos", rule, x, evidence,
                                    AlertEntity(destination_ip=dst, destination_port=port), source_name,
                                    extra={"sources_over_rate": x, "per_source_threshold": per_source,
                                           "sample_sources": sorted(attackers)[:50]}))
    return alerts


# --- Signature rules -------------------------------------------------------------------


def _uri(record: EventRecord) -> str | None:
    for key in ("uri", "url"):
        value = record.metadata.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def detect_sql_injection(records: Sequence[EventRecord], ctx: RuleContext) -> list[AlertCandidate]:
    alerts = []
    for rule_id, rule in ctx.config.signatures.items():
        patterns = rule.compiled()
        groups: dict[tuple, list[tuple[EventRecord, list[int]]]] = defaultdict(list)
        for record in records:
            uri = _uri(record)
            if not uri:
                continue
            decoded = unquote_plus(unquote_plus(uri))  # attackers often double-encode
            hits = [i for i, p in enumerate(patterns) if p.search(decoded)]
            if hits:
                groups[(record.source_name, record.source_ip, record.destination_ip, record.destination_port)].append(
                    (record, hits))
        for (source_name, src, dst, port), matches in groups.items():
            evidence = sorted((r for r, _ in matches), key=lambda r: (r.timestamp is None, r.timestamp or 0, r.id))
            timed = [r.timestamp for r in evidence if r.timestamp is not None]
            confidence, basis = signature_confidence(rule.prior)
            severity, severity_basis = severity_for(rule.category, ctx.config, target_ip=dst,
                                                    critical_assets=ctx.critical_assets)
            roots = {r.root for r in evidence}
            alerts.append(AlertCandidate(
                category=rule.category, detection_confidence=confidence, confidence_basis=basis, severity=severity,
                severity_basis=severity_basis, method=DetectionMethod.RULE, detection_source=source_name,
                detector_id=RULE_DETECTOR, detector_version=ctx.config.version, rule_id=rule_id,
                rule_version=rule.version, entity=AlertEntity(source_ip=src, destination_ip=dst, destination_port=port),
                window_start=min(timed) if timed else None, window_end=max(timed) if timed else None,
                measurement={"matching_requests": len(evidence),
                             "patterns_matched": sorted({i for _, hits in matches for i in hits}),
                             "rule_file_sha256": ctx.config.file_sha256},
                event_ids=[r.id for r in evidence], event_count=len(evidence),
                evidence_root_ids=list(roots), evidence_root_count=len(roots)))
    return alerts


# --- Suricata alerts ---------------------------------------------------------------------


@dataclass
class SuricataImport:
    alerts: list[AlertCandidate]
    unmapped_priority: int = 0


def suricata_category(signature: str, category: str, config: DetectionConfig) -> AttackCategory:
    text = f" {signature} {category} ".lower()
    for entry in config.suricata.category_map:
        if entry.match.lower() in text:
            return entry.category
    return config.suricata.default_category


def import_suricata_alerts(records: Sequence[EventRecord], ctx: RuleContext) -> SuricataImport:
    groups: dict[tuple, list[EventRecord]] = defaultdict(list)
    for record in records:
        if record.event_type == "suricata.alert" and record.metadata.get("signature_id") is not None:
            meta = record.metadata
            groups[(record.source_name, meta.get("signature_id"), meta.get("rev"), record.source_ip,
                    record.destination_ip)].append(record)
    result = SuricataImport(alerts=[])
    for (source_name, sid, rev, src, dst), items in groups.items():
        items.sort(key=lambda r: (r.timestamp is None, r.timestamp or 0, r.id))
        meta = items[0].metadata
        scored = suricata_confidence(meta.get("severity"), ctx.config)
        if scored is None:
            result.unmapped_priority += len(items)
            continue
        confidence, basis = scored
        category = suricata_category(str(meta.get("signature", "")), str(meta.get("category", "")), ctx.config)
        severity, severity_basis = severity_for(category, ctx.config, target_ip=dst, critical_assets=ctx.critical_assets)
        timed = [r.timestamp for r in items if r.timestamp is not None]
        ports = {r.destination_port for r in items}
        roots = {r.root for r in items}
        result.alerts.append(AlertCandidate(
            category=category, detection_confidence=confidence, confidence_basis=basis, severity=severity,
            severity_basis=severity_basis, method=DetectionMethod.IDS, detection_source=source_name,
            detector_id=SURICATA_DETECTOR, detector_version=ctx.config.suricata.version, rule_id=f"sid:{sid}",
            rule_version=str(rev) if rev is not None else None,
            entity=AlertEntity(source_ip=src, destination_ip=dst,
                               destination_port=ports.pop() if len(ports) == 1 else None),
            window_start=min(timed) if timed else None, window_end=max(timed) if timed else None,
            measurement={"suricata_alerts": len(items), "signature": str(meta.get("signature", ""))[:200],
                         "suricata_category": str(meta.get("category", ""))[:100], "priority": meta.get("severity"),
                         "category_mapping": "keyword map in the rule file (provisional)"},
            event_ids=[r.id for r in items], event_count=len(items),
            evidence_root_ids=list(roots), evidence_root_count=len(roots)))
    return result


WINDOWED_DETECTORS: dict[str, Callable[[Sequence[EventRecord], RuleContext], list[AlertCandidate]]] = {
    "port_scan": detect_port_scan, "brute_force": detect_brute_force, "dos": detect_dos, "ddos": detect_ddos,
    "sql_injection_uri": detect_sql_injection,
}
