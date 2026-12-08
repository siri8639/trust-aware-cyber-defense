"""Incident reports (design: Agent 7; "Dashboard and report labels"; privacy section).

One structured document is built from stored records only, then rendered as JSON,
Markdown or PDF. Every format carries the same content:
  - the five measures under separate labels: Trust score, Coverage, Confidence (not yet
    quantified), Detection confidence and Severity; never merged into one number;
  - the Trust Evaluation section: every factor with its value, weight and basis, the
    missing factors with their reasons, coverage and confidence status;
  - data-mode labels, provenance (file hashes, record counts, agent executions);
  - a list of missing parts when any stage has not run: the report is then "incomplete".
The redacted variant (the default) partly masks internal addresses and leaves out raw
event data and payloads. Text is generated from templates; no language model writes it.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fpdf import FPDF
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (AgentExecution, Alert, AnalystFeedback, Decision, DecisionPolicyVersion, Incident,
                        IncidentAlert, IngestionJob, NetworkEvent, ResponseAction, TrustEvaluation, TrustWeightSet)
from app.models.enums import RedactionLevel
from app.schemas.monitoring import mask_values
from app.trust.engine import FACTORS, LABELS

REPORT_SCHEMA_VERSION = "1.0"


def _latest(session: Session, agent: str, reference: str) -> AgentExecution | None:
    return session.scalars(select(AgentExecution).where(AgentExecution.agent_name == agent,
                                                        AgentExecution.input_reference == reference)
                           .order_by(AgentExecution.id.desc()).limit(1)).first()


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _alert_section(session: Session, alert: Alert, missing: list[str]) -> dict[str, Any]:
    evidence = alert.evidence or {}
    section: dict[str, Any] = {
        "alert_id": alert.id, "status": alert.status.value, "category": alert.attack_type.value,
        "data_mode": evidence.get("data_mode"),
        "detection": {"method": alert.detection_method.value, "detector": alert.detector_id,
                      "detector_version": alert.detector_version, "rule": alert.rule_id,
                      "rule_version": alert.rule_version, "model_version_id": alert.model_version_id,
                      "source": alert.detection_source},
        "detection_confidence": {"value": float(alert.detection_confidence), "basis": alert.confidence_basis},
        "severity": {"value": alert.severity.value, "basis": alert.severity_basis},
        "entity": evidence.get("entity"), "window_start": evidence.get("window_start"),
        "window_end": evidence.get("window_end"), "measurement": evidence.get("measurement"),
        "evidence": {"event_count": evidence.get("event_count"), "evidence_roots": evidence.get("evidence_root_count"),
                     "flags": evidence.get("flags") or []},
    }
    analysis = _latest(session, "threat_analysis", f"alert:{alert.id}")
    if analysis is None or analysis.status.value != "succeeded":
        missing.append(f"alert {alert.id}: threat assessment " + ("not run" if analysis is None else "failed"))
        section["threat_assessment"] = None
    else:
        payload = (analysis.output or {}).get("payload") or {}
        section["threat_assessment"] = {
            "assessed_at": _iso(analysis.created_at), "reputation": payload.get("reputation"),
            "indicators": payload.get("indicators"),
            "findings": [{k: f.get(k) for k in ("provider", "indicator", "status", "reason", "mode", "verdict",
                                                "reputation", "fetched_at", "stale", "counts_for_trust")}
                         for f in payload.get("findings", [])],
            "techniques": payload.get("techniques"), "cves": [{"id": c["id"], "status": c["finding"]["status"],
                                                               "details": c["finding"].get("details")}
                                                              for c in payload.get("cves", [])],
            "severity_adjustment": payload.get("severity_adjustment"), "conflicts": payload.get("conflicts"),
            "missing": payload.get("missing")}
    trust = session.execute(select(TrustEvaluation, TrustWeightSet.version).join(TrustWeightSet)
                            .where(TrustEvaluation.alert_id == alert.id)
                            .order_by(TrustEvaluation.id.desc()).limit(1)).first()
    if trust is None:
        missing.append(f"alert {alert.id}: trust evaluation not run")
        section["trust_evaluation"] = None
    else:
        row, version = trust
        basis = row.factor_basis or {}
        section["trust_evaluation"] = {
            "evaluated_at": _iso(row.created_at),
            "trust_score": float(row.trust_score) if row.trust_score is not None else None,
            "coverage": float(row.coverage), "confidence": "not yet quantified", "band": basis.get("_band"),
            "flags": list(row.flags), "weight_set_version": version,
            "factors": [{"name": LABELS[f], "key": f, "value": basis.get(f, {}).get("value"),
                         "weight": basis.get(f, {}).get("weight"), "basis": basis.get(f, {}).get("basis"),
                         "missing_reason": basis.get(f, {}).get("missing_reason")} for f in FACTORS],
            "explanation": row.explanation}
    decision = session.execute(select(Decision, DecisionPolicyVersion.version).join(DecisionPolicyVersion)
                               .where(Decision.alert_id == alert.id).order_by(Decision.id.desc()).limit(1)).first()
    if decision is None:
        missing.append(f"alert {alert.id}: no decision")
        section["decision"] = None
    else:
        row, version = decision
        section["decision"] = {"decision_id": row.id, "rule": row.rule_id, "action": row.action.value,
                               "policy_version": version, "reasons": row.reasons, "decided_at": _iso(row.created_at)}
    return section


def build_document(session: Session, incident: Incident, level: RedactionLevel,
                   generated_at: datetime | None = None) -> dict[str, Any]:
    generated_at = generated_at or datetime.now(timezone.utc)
    alert_ids = sorted({incident.alert_id, *session.scalars(
        select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == incident.id)).all()})
    missing: list[str] = []
    alerts = [_alert_section(session, session.get(Alert, a), missing) for a in alert_ids]  # type: ignore[arg-type]
    primary = alerts[0]
    trust = primary.get("trust_evaluation") or {}
    actions = session.scalars(select(ResponseAction).where(ResponseAction.incident_id == incident.id)
                              .order_by(ResponseAction.id)).all()
    if not actions:
        missing.append("no response actions recorded")
    feedback = session.scalars(select(AnalystFeedback).where(AnalystFeedback.alert_id.in_(alert_ids))
                               .order_by(AnalystFeedback.id)).all()
    event_ids = [e for a in alert_ids for e in ((session.get(Alert, a).evidence or {}).get("event_ids") or [])]  # type: ignore[union-attr]
    job_ids = sorted({j for j in session.scalars(select(NetworkEvent.ingestion_job_id).where(
        NetworkEvent.id.in_(event_ids[:5000]))).all() if j is not None})
    jobs = session.scalars(select(IngestionJob).where(IngestionJob.id.in_(job_ids))).all()
    document: dict[str, Any] = {
        "report_schema_version": REPORT_SCHEMA_VERSION, "variant": level.value, "generated_at": _iso(generated_at),
        "complete": not missing, "missing_parts": missing,
        "incident": {"id": incident.id, "name": incident.incident_name, "status": incident.incident_status.value,
                     "category": incident.attack_type.value, "legal_hold": incident.legal_hold,
                     "created_at": _iso(incident.created_at), "updated_at": _iso(incident.updated_at)},
        "data_modes": sorted({a.get("data_mode") or "unknown" for a in alerts}),
        "measures": {  # five separate labels, never combined
            "Trust score": trust.get("trust_score"), "Coverage": trust.get("coverage"),
            "Confidence": "Not yet quantified",
            "Detection confidence": primary["detection_confidence"]["value"], "Severity": primary["severity"]["value"]},
        "alerts": alerts,
        "response_actions": [{"id": a.id, "type": a.action_type.value, "target": a.target, "mode": a.mode.value,
                              "authorization": a.authorization_status.value, "execution": a.execution_status.value,
                              "reason": a.reason, "executed_at": _iso(a.executed_at)} for a in actions],
        "feedback": [{"type": f.feedback_type.value, "verified": f.verified, "voided": f.voided,
                      "comments": f.comments if level is RedactionLevel.FULL else None,
                      "recorded_at": _iso(f.created_at)} for f in feedback],
        "provenance": {"ingestion_jobs": [{"id": j.id, "source_type": j.source_type.value, "data_mode": j.data_mode.value,
                                           "file_sha256": j.file_sha256, "original_filename": j.original_filename,
                                           "accepted": j.accepted_count, "rejected": j.rejected_count} for j in jobs],
                       "event_count": len(event_ids)},
        "notes": ["Detection confidence, severity and reputation values marked provisional are uncalibrated "
                  "starting values (Phase 6 calibrates them).",
                  "Confidence in this assessment is not yet quantified; coverage is not confidence."],
    }
    if level is RedactionLevel.REDACTED:
        for job in document["provenance"]["ingestion_jobs"]:
            job["original_filename"] = None
        document = mask_values(document)
        document["redaction"] = "internal addresses partly masked; raw event data, payloads, file names and " \
                                "feedback comments left out"
    return document


# --- Markdown ---------------------------------------------------------------------------------


def _fmt(value: Any) -> str:
    if value is None:
        return "no data"
    if isinstance(value, float):
        return f"{value:.4f}".rstrip("0").rstrip(".") if value % 1 else f"{value:.0f}"
    return str(value)


def to_markdown(doc: dict[str, Any]) -> str:
    inc = doc["incident"]
    lines = [f"# Incident report: {inc['name']}", "",
             f"Incident {inc['id']} - status **{inc['status']}** - category {inc['category']} - "
             f"data mode: {', '.join(doc['data_modes'])}", f"Report variant: **{doc['variant']}**, generated "
             f"{doc['generated_at']}", ""]
    if not doc["complete"]:
        lines += ["> **Incomplete report.** Missing parts:", *[f"> - {m}" for m in doc["missing_parts"]], ""]
    lines += ["## Measures (reported separately)", "", "| Measure | Value |", "| --- | --- |",
              *[f"| {k} | {_fmt(v)} |" for k, v in doc["measures"].items()], ""]
    for alert in doc["alerts"]:
        det = alert["detection"]
        entity = alert.get("entity") or {}
        lines += [f"## Alert {alert['alert_id']}: {alert['category']}", "",
                  f"- Detector: {det['detector']} {det['detector_version']}, method {det['method']}, rule "
                  f"{det['rule'] or '-'} v{det['rule_version'] or '-'}, source {det['source']}",
                  f"- Entity: {entity.get('source_ip') or '-'} -> {entity.get('destination_ip') or '-'}"
                  f"{':' + str(entity['destination_port']) if entity.get('destination_port') is not None else ''}",
                  f"- Window: {alert.get('window_start') or 'no original time'} to {alert.get('window_end') or '-'}",
                  f"- Detection confidence: {_fmt(alert['detection_confidence']['value'])} "
                  f"(provisional: {alert['detection_confidence']['basis'].get('provisional')})",
                  f"- Severity: {alert['severity']['value']} (base {alert['severity']['basis'].get('base')}; "
                  f"escalations: {', '.join(alert['severity']['basis'].get('escalations') or []) or 'none'})",
                  f"- Evidence: {alert['evidence']['event_count']} events, {alert['evidence']['evidence_roots']} "
                  f"independent roots", ""]
        ta = alert.get("threat_assessment")
        lines += ["### Threat assessment", ""]
        if ta is None:
            lines += ["Not available.", ""]
        else:
            lines += [f"Reputation: {_fmt(ta['reputation'])}", "", "| Provider | Indicator | Status | Mode | Verdict | "
                      "Fetched | Stale |", "| --- | --- | --- | --- | --- | --- | --- |"]
            lines += [f"| {f['provider']} | {f['indicator']} | {f['status']} | {f['mode'] or '-'} | {f['verdict'] or '-'} "
                      f"| {f['fetched_at'] or '-'} | {f['stale']} |" for f in ta["findings"]]
            lines += ["", "ATT&CK: " + (", ".join(f"{t['id']} {t['name']}" for t in ta["techniques"] or []) or "none"),
                      *([f"Conflict: {c}" for c in ta["conflicts"] or []]), ""]
        te = alert.get("trust_evaluation")
        lines += ["### Trust evaluation", ""]
        if te is None:
            lines += ["Not available.", ""]
        else:
            lines += [f"Trust score {_fmt(te['trust_score'])} ({te['band']}), coverage {_fmt(te['coverage'])}, "
                      f"confidence {te['confidence']}, weight set {te['weight_set_version']}. "
                      f"Flags: {', '.join(te['flags']) or 'none'}.", "",
                      "| Factor | Weight | Value | Missing because |", "| --- | --- | --- | --- |"]
            lines += [f"| {f['name']} | {_fmt(f['weight'])} | {_fmt(f['value'])} | {f['missing_reason'] or ''} |"
                      for f in te["factors"]]
            lines.append("")
        d = alert.get("decision")
        lines += ["### Decision", "", "Not available." if d is None else
                  f"{d['action']} by rule {d['rule']} (policy {d['policy_version']}): {'; '.join(d['reasons'])}", ""]
    lines += ["## Response actions", ""]
    lines += [f"- {a['type']} {a['target']}: mode {a['mode']}, authorization {a['authorization']}, execution "
              f"{a['execution']}" for a in doc["response_actions"]] or ["None recorded."]
    lines += ["", "## Provenance", ""]
    lines += [f"- Job {j['id']}: {j['source_type']} ({j['data_mode']}), SHA-256 {j['file_sha256']}, "
              f"{j['accepted']} accepted / {j['rejected']} rejected" for j in doc["provenance"]["ingestion_jobs"]]
    lines += ["", "## Notes", "", *[f"- {n}" for n in doc["notes"]]]
    if doc.get("redaction"):
        lines += [f"- Redacted: {doc['redaction']}."]
    return "\n".join(lines) + "\n"


# --- PDF ----------------------------------------------------------------------------------


def _latin1(text: str) -> str:
    return text.replace("→", "->").replace("—", "-").encode("latin-1", "replace").decode("latin-1")


def to_pdf(markdown: str) -> bytes:
    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    width = pdf.w - pdf.l_margin - pdf.r_margin
    for line in markdown.splitlines():
        text = _latin1(line)
        if text.startswith("# "):
            pdf.set_font("Helvetica", "B", 15)
            pdf.multi_cell(width, 8, text[2:], new_x="LMARGIN", new_y="NEXT")
        elif text.startswith("## "):
            pdf.set_font("Helvetica", "B", 12)
            pdf.ln(2)
            pdf.multi_cell(width, 7, text[3:], new_x="LMARGIN", new_y="NEXT")
        elif text.startswith("### "):
            pdf.set_font("Helvetica", "B", 10.5)
            pdf.multi_cell(width, 6, text[4:], new_x="LMARGIN", new_y="NEXT")
        elif text.startswith("| ---"):
            continue
        elif text.strip():
            pdf.set_font("Courier" if text.startswith("|") else "Helvetica", "", 8.5 if text.startswith("|") else 10)
            pdf.multi_cell(width, 5, text.replace("**", ""), new_x="LMARGIN", new_y="NEXT")
        else:
            pdf.ln(2)
    return bytes(pdf.output())
