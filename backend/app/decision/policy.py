"""Versioned decision policy (design: "Decision policy and response safety").

decide() is a pure function: the first rule whose conditions all hold wins, and its id,
the policy version and the reasons are returned. No language model takes part.
The loader refuses a policy whose rule ids repeat, whose last rule is not an
unconditional catch-all, or that uses an unknown condition or action.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import DecisionPolicyVersion
from app.models.enums import AttackCategory, DecisionAction, Severity

POLICY_FILE = Path(__file__).with_name("policy.yaml")
FLAG_ALIASES = {"conflict": "conflicting_evidence"}


class PolicyError(Exception):
    """The policy file is invalid; the message is safe to show."""


class Conditions(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    pipeline_complete: bool | None = None
    coverage_lt: float | None = Field(default=None, ge=0, le=1)
    severity: Severity | None = None
    severity_in: tuple[Severity, ...] | None = None
    trust_lt: float | None = Field(default=None, ge=0, le=100)
    trust_gte: float | None = Field(default=None, ge=0, le=100)
    flag: str | None = None
    category: AttackCategory | None = None
    internal_host_involved: bool | None = None
    source_external: bool | None = None

    def is_empty(self) -> bool:
        return all(v is None for v in self.model_dump().values())


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str = Field(pattern=r"^R\d{1,3}$")
    when: Conditions
    action: DecisionAction
    escalate_if_severity_in: tuple[Severity, ...] = ()


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    policy_version: str = Field(min_length=1, max_length=50)
    rules: tuple[Rule, ...] = Field(min_length=1)
    content: str = ""
    content_sha256: str = ""

    @field_validator("rules")
    @classmethod
    def _rules(cls, rules: tuple[Rule, ...]) -> tuple[Rule, ...]:
        ids = [r.id for r in rules]
        if len(ids) != len(set(ids)):
            raise ValueError(f"rule ids repeat: {sorted({i for i in ids if ids.count(i) > 1})}")
        if not rules[-1].when.is_empty():
            raise ValueError(f"the last rule ({rules[-1].id}) must be an unconditional catch-all (when: {{}})")
        return rules


class DecisionInput(BaseModel):
    """Everything a rule can test; built by the Decision agent from stored records."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    pipeline_complete: bool
    upstream_problems: tuple[str, ...] = ()
    severity: Severity | None
    trust_score: float | None = Field(default=None, ge=0, le=100)
    coverage: float | None = Field(default=None, ge=0, le=1)
    flags: tuple[str, ...] = ()
    category: AttackCategory | None
    internal_host_involved: bool
    source_external: bool

    @model_validator(mode="after")
    def _complete_needs_values(self) -> DecisionInput:
        if self.pipeline_complete and None in (self.severity, self.trust_score, self.coverage, self.category):
            raise ValueError("a complete pipeline must supply severity, trust score, coverage and category")
        return self


class DecisionResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    rule_id: str
    action: DecisionAction
    policy_version: str
    reasons: list[str]
    input_hash: str


def _matches(c: Conditions, d: DecisionInput) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    checks: list[tuple[bool, str]] = []
    if c.pipeline_complete is not None:
        checks.append((d.pipeline_complete == c.pipeline_complete,
                       "pipeline incomplete: " + "; ".join(d.upstream_problems) if not d.pipeline_complete
                       else "pipeline complete"))
    if not d.pipeline_complete and c.pipeline_complete is None and not c.is_empty():
        return False, []  # on incomplete inputs only pipeline rules or the catch-all may decide
    if c.coverage_lt is not None:
        checks.append((d.coverage is not None and d.coverage < c.coverage_lt, f"coverage {d.coverage} < {c.coverage_lt}"))
    if c.severity is not None:
        checks.append((d.severity == c.severity, f"severity {getattr(d.severity, 'value', None)}"))
    if c.severity_in is not None:
        checks.append((d.severity in c.severity_in, f"severity {getattr(d.severity, 'value', None)} in "
                                                     f"{[s.value for s in c.severity_in]}"))
    if c.trust_lt is not None:
        checks.append((d.trust_score is not None and d.trust_score < c.trust_lt, f"trust {d.trust_score} < {c.trust_lt}"))
    if c.trust_gte is not None:
        checks.append((d.trust_score is not None and d.trust_score >= c.trust_gte,
                       f"trust {d.trust_score} >= {c.trust_gte}"))
    if c.flag is not None:
        flag = FLAG_ALIASES.get(c.flag, c.flag)
        checks.append((flag in d.flags, f"flag {flag}"))
    if c.category is not None:
        checks.append((d.category == c.category, f"category {getattr(d.category, 'value', None)}"))
    if c.internal_host_involved is not None:
        checks.append((d.internal_host_involved == c.internal_host_involved, "internal host involved"))
    if c.source_external is not None:
        checks.append((d.source_external == c.source_external, "source address is external"))
    for ok, reason in checks:
        if not ok:
            return False, []
        reasons.append(reason)
    return True, reasons or ["no other rule matched (catch-all)"]


def decide(policy: Policy, data: DecisionInput) -> DecisionResult:
    digest = hashlib.sha256((policy.content_sha256 + data.model_dump_json()).encode()).hexdigest()
    for rule in policy.rules:
        ok, reasons = _matches(rule.when, data)
        if not ok:
            continue
        action = rule.action
        if rule.escalate_if_severity_in and data.severity in rule.escalate_if_severity_in:
            action = DecisionAction.ESCALATE
            reasons.append(f"escalated: severity {data.severity.value}")  # type: ignore[union-attr]
        return DecisionResult(rule_id=rule.id, action=action, policy_version=policy.policy_version, reasons=reasons,
                              input_hash=digest)
    raise PolicyError("no rule matched; the catch-all is missing")  # unreachable for a validated policy


def load_policy(path: Path | None = None) -> Policy:
    path = path or POLICY_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise PolicyError(f"cannot read {path.name}: {type(error).__name__}") from None
    return policy_from_text(text, path.name)


def policy_from_text(text: str, name: str = "policy") -> Policy:
    """Parse policy text (also used by replay on a stored policy version)."""
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError:
        raise PolicyError(f"{name} is not valid YAML") from None
    if not isinstance(parsed, dict):
        raise PolicyError(f"{name} must be a mapping")
    path = Path(name)
    try:
        return Policy(**parsed, content=text, content_sha256=hashlib.sha256(text.encode()).hexdigest())
    except ValidationError as error:
        problems = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors()[:10])
        raise PolicyError(f"invalid {path.name}: {problems}") from None


def sync_policy(session: Session, policy: Policy) -> DecisionPolicyVersion:
    """Store the policy version with its hash. A stored version is never edited in place. Caller commits."""
    row = session.scalars(select(DecisionPolicyVersion).where(
        DecisionPolicyVersion.version == policy.policy_version)).one_or_none()
    if row is None:
        row = DecisionPolicyVersion(version=policy.policy_version, content=policy.content,
                                    content_sha256=policy.content_sha256)
        session.add(row)
        session.flush()
    elif row.content_sha256 != policy.content_sha256:
        raise PolicyError(f"policy version {policy.policy_version} is already stored with different content; "
                          "give the changed policy a new policy_version")
    return row


def describe(policy: Policy) -> list[dict[str, Any]]:
    return [{"id": r.id, "when": {k: v for k, v in r.when.model_dump(mode="json").items() if v is not None},
             "action": r.action.value, "escalate_if_severity_in": [s.value for s in r.escalate_if_severity_in]}
            for r in policy.rules]
