"""Phase 3.6: the decision policy (pure). Loader checks, the design's examples, and rule priority.

Rule priority (design): "For every pair of rules that can both match, a test builds an alert
matching both and checks that the higher rule wins." Here every combination on a grid of
inputs is enumerated, every pair that can co-match is found, and the first matching rule
must always be the one decide() returns.
"""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from app.decision.policy import POLICY_FILE, DecisionInput, PolicyError, _matches, decide, load_policy
from app.models.enums import AttackCategory, DecisionAction, Severity


@pytest.fixture(scope="module")
def policy():  # noqa: ANN201
    return load_policy()


def make(**kw: object) -> DecisionInput:
    values: dict[str, object] = dict(pipeline_complete=True, severity=Severity.HIGH, trust_score=80.0, coverage=0.85,
                                     flags=(), category=AttackCategory.BRUTE_FORCE, internal_host_involved=True,
                                     source_external=True)
    values.update(kw)
    return DecisionInput(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(("change", "message"), [
    (("  - {id: R9, when: {}, action: investigate}\n", ""), "unconditional catch-all"),
    (("id: R8,", "id: R7,"), "rule ids repeat"),
    (("coverage_lt: 0.6", "coverage_below: 0.6"), "Extra inputs"),
    (("action: warn", "action: shutdown"), "action"),
])
def test_loader_refuses_bad_policies(tmp_path: Path, change: tuple[str, str], message: str) -> None:
    text = POLICY_FILE.read_text(encoding="utf-8")
    assert change[0] in text
    path = tmp_path / "policy.yaml"
    path.write_text(text.replace(change[0], change[1], 1), encoding="utf-8")
    with pytest.raises(PolicyError, match=message):
        load_policy(path)


def test_design_decision_examples(policy) -> None:  # noqa: ANN001
    rows = [
        (make(pipeline_complete=False, upstream_problems=("detection agent timed out",), severity=None,
              trust_score=None, coverage=None, category=None), "R0", DecisionAction.INVESTIGATE),
        (make(severity=Severity.CRITICAL, trust_score=40, coverage=0.70, category=AttackCategory.MALWARE),
         "R2", DecisionAction.INVESTIGATE),
        (make(severity=Severity.HIGH, trust_score=55, coverage=0.85, flags=("conflicting_evidence",),
              category=AttackCategory.DDOS), "R3", DecisionAction.ESCALATE),
        (make(severity=Severity.MEDIUM, trust_score=18, coverage=0.70, flags=("unknown_source",),
              category=AttackCategory.DOS), "R4", DecisionAction.DEPRIORITIZE_PENDING_REVIEW),
        (make(severity=Severity.HIGH, trust_score=87.1, coverage=0.70), "R6", DecisionAction.RECOMMEND_BLOCK),
        (make(severity=Severity.LOW, trust_score=82, coverage=0.85, category=AttackCategory.PORT_SCAN),
         "R8", DecisionAction.WARN),
        (make(coverage=0.30, trust_score=90), "R1", DecisionAction.INVESTIGATE),  # trust case 3 / design Alert A
        (make(severity=Severity.CRITICAL, trust_score=80, category=AttackCategory.MALWARE), "R5",
         DecisionAction.RECOMMEND_ISOLATION),
        (make(severity=Severity.HIGH, trust_score=60), "R7", DecisionAction.ESCALATE),
        (make(severity=Severity.MEDIUM, trust_score=40), "R9", DecisionAction.INVESTIGATE),
        (make(severity=Severity.LOW, trust_score=20, flags=("conflicting_evidence",)), "R3", DecisionAction.INVESTIGATE),
    ]
    for data, rule, action in rows:
        result = decide(policy, data)
        assert (result.rule_id, result.action) == (rule, action), data
        assert result.policy_version == "1.0.0" and result.reasons
    r0 = decide(policy, rows[0][0])
    assert "detection agent timed out" in r0.reasons[0]


def test_incomplete_inputs_need_r0_or_the_catch_all(policy) -> None:  # noqa: ANN001
    with pytest.raises(ValueError):
        make(trust_score=None)  # a complete pipeline must supply every value
    without_r0 = policy.model_copy(update={"rules": policy.rules[1:]})
    result = decide(without_r0, make(pipeline_complete=False, severity=None, trust_score=None, coverage=None,
                                     category=None))
    assert result.rule_id == "R9"


def test_rule_priority_on_every_combination(policy) -> None:  # noqa: ANN001
    grid = itertools.product(
        (True, False), list(Severity), (0.0, 20.0, 24.99, 25.0, 49.99, 50.0, 74.99, 75.0, 100.0),
        (0.3, 0.59, 0.6, 1.0), ((), ("conflicting_evidence",)), list(AttackCategory), (True, False), (True, False))
    co_matching: set[tuple[str, str]] = set()
    checked = 0
    for complete, severity, trust, coverage, flags, category, internal, external in grid:
        if not complete and severity is not Severity.LOW:
            continue  # incomplete inputs do not depend on the other values
        data = DecisionInput(pipeline_complete=complete, severity=severity, trust_score=trust, coverage=coverage,
                             flags=flags, category=category, internal_host_involved=internal,
                             source_external=external)
        matching = [rule.id for rule in policy.rules if _matches(rule.when, data)[0]]
        assert matching, data
        assert decide(policy, data).rule_id == matching[0]  # the highest matching rule always wins
        co_matching.update(itertools.combinations(matching, 2))
        checked += 1
    assert checked > 10_000
    # Pairs the design names, and every rule paired with the catch-all, were exercised.
    assert ("R3", "R4") in co_matching and ("R1", "R4") in co_matching and ("R2", "R3") in co_matching
    assert ("R5", "R6") in co_matching and ("R6", "R7") in co_matching
    assert {f"R{i}" for i in range(1, 9)} <= {a for a, b in co_matching if b == "R9"}
