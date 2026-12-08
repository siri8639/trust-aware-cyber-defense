"""Reconstructing a decision (design: "Reconstructing a decision").

For one execution id, every stored trust evaluation and decision is recomputed from what
was stored: the factor values with their basis, the input flags, thresholds and weight-set
version for trust; the decision inputs and the stored policy version text for decisions.
Results are compared with the stored scores, explanation text and hashes. A mismatch is
reported, never corrected.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.decision.policy import DecisionInput, PolicyError, decide, policy_from_text
from app.models import AgentExecution, Decision, DecisionPolicyVersion, TrustEvaluation, TrustWeightSet
from app.trust.engine import FACTORS, FactorValue, Thresholds, TrustInputs, WeightSet, evaluate


def _replay_trust(row: TrustEvaluation, weights: TrustWeightSet) -> dict[str, Any]:
    basis = row.factor_basis or {}
    if "_input_flags" not in basis or "_thresholds" not in basis:
        return {"evaluation_id": row.id, "replayable": False,
                "reason": "stored before replay data (input flags, thresholds) was recorded"}
    inputs = TrustInputs(factors={f: FactorValue(value=basis[f]["value"], basis=basis[f]["basis"],
                                                 missing_reason=basis[f]["missing_reason"]) for f in FACTORS},
                         input_flags=basis["_input_flags"])
    result = evaluate(inputs, WeightSet(version=weights.version, weights=weights.weights),
                      Thresholds(**basis["_thresholds"]))
    stored_score = float(row.trust_score) if row.trust_score is not None else None
    checks = {"input_hash": result.input_hash == row.input_hash,
              "trust_score": result.trust_score == stored_score,
              "coverage": abs(result.coverage - float(row.coverage)) < 1e-6,
              "flags": result.flags == list(row.flags), "explanation": result.explanation == row.explanation}
    return {"evaluation_id": row.id, "alert_id": row.alert_id, "replayable": True, "matches": all(checks.values()),
            "checks": checks, "stored_score": stored_score, "recomputed_score": result.trust_score,
            "weight_set_version": weights.version}


def _replay_decision(session: Session, execution: AgentExecution) -> dict[str, Any]:
    payload = (execution.output or {}).get("payload") or {}
    if "inputs" not in payload or "result" not in payload:
        return {"execution_record": execution.id, "replayable": False, "reason": "no stored decision inputs"}
    stored = payload["result"]
    version = session.scalars(select(DecisionPolicyVersion).where(
        DecisionPolicyVersion.version == stored["policy_version"])).one_or_none()
    if version is None:
        return {"decision_id": payload.get("decision_id"), "replayable": False,
                "reason": f"policy version {stored['policy_version']} is not stored"}
    try:
        policy = policy_from_text(version.content, f"policy {version.version}")
    except PolicyError as error:
        return {"decision_id": payload.get("decision_id"), "replayable": False, "reason": str(error)}
    result = decide(policy, DecisionInput(**payload["inputs"]))
    row = session.get(Decision, payload.get("decision_id"))
    checks = {"rule_id": result.rule_id == stored["rule_id"], "action": result.action.value == stored["action"],
              "input_hash": result.input_hash == stored["input_hash"],
              "stored_row": row is not None and row.rule_id == result.rule_id and row.action == result.action}
    return {"decision_id": payload.get("decision_id"), "alert_id": payload.get("alert_id"), "replayable": True,
            "matches": all(checks.values()), "checks": checks, "stored": {"rule_id": stored["rule_id"],
                                                                          "action": stored["action"]},
            "recomputed": {"rule_id": result.rule_id, "action": result.action.value},
            "policy_version": version.version}


def replay(session: Session, execution_id: uuid.UUID) -> dict[str, Any]:
    trust_rows = session.execute(select(TrustEvaluation, TrustWeightSet).join(TrustWeightSet)
                                 .where(TrustEvaluation.execution_id == execution_id)
                                 .order_by(TrustEvaluation.id)).all()
    decisions = session.scalars(select(AgentExecution).where(
        AgentExecution.execution_id == execution_id, AgentExecution.agent_name == "decision")
        .order_by(AgentExecution.id)).all()
    trust = [_replay_trust(row, weights) for row, weights in trust_rows]
    decided = [_replay_decision(session, e) for e in decisions if e.status.value == "succeeded"]
    mismatches = [r for r in trust + decided if r.get("replayable") and not r["matches"]]
    return {"execution_id": str(execution_id), "trust_evaluations": trust, "decisions": decided,
            "replayed": sum(1 for r in trust + decided if r.get("replayable")), "mismatches": len(mismatches),
            "ok": not mismatches}
