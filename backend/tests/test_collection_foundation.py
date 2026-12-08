"""Phase 3.2.1: normalized event contract, redaction, message envelope and the agent base class."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import BaseModel, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.base_agent import AgentError, BaseAgent
from app.collection.redaction import MAX_PAYLOAD_BYTES, REDACTED, redact_record, redact_url
from app.models import AgentExecution
from app.models.enums import AgentStatus
from app.schemas.events import NormalizedEvent, rejection_reason
from app.schemas.messages import AgentMessage

T = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)


def event(**overrides: object) -> NormalizedEvent:
    values = {"event_type": "zeek.conn", "source_name": "zeek", "timestamp": T, "source_ip": "10.0.0.5",
              "destination_ip": "192.0.2.10", "source_port": 51000, "destination_port": 22, "protocol": "TCP",
              "record_offset": 0}
    return NormalizedEvent(**{**values, **overrides})


# --- NormalizedEvent -----------------------------------------------------------


def test_normalizes_ip_protocol_and_timezone() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    e = event(source_ip=" 2001:DB8::1 ", protocol="TCP", timestamp=T.astimezone(ist))
    assert e.source_ip == "2001:db8::1" and e.protocol == "tcp"
    assert e.timestamp == T and e.timestamp.tzinfo == timezone.utc
    assert e.original_time_present


def test_missing_values_stay_missing() -> None:
    e = event(timestamp=None, source_ip=None, source_port=None, protocol=None)
    assert e.timestamp is None and not e.original_time_present
    assert e.source_ip is None and e.source_port is None and e.protocol is None


@pytest.mark.parametrize(
    ("overrides", "reason_part"),
    [
        ({"source_ip": "999.1.1.1"}, "source_ip: is not a valid IP address"),
        ({"destination_ip": "not-an-ip"}, "destination_ip: is not a valid IP address"),
        ({"destination_port": 70000}, "destination_port"),
        ({"timestamp": datetime(2026, 1, 1, 10, 0)}, "timestamp: timestamp has no time zone"),
        ({"timestamp": datetime.now(timezone.utc) + timedelta(days=3)}, "timestamp: timestamp is in the future"),
        ({"event_type": "Bad Type!"}, "event_type"),
    ],
)
def test_invalid_values_are_rejected_without_echoing_them(overrides: dict, reason_part: str) -> None:
    with pytest.raises(ValidationError) as caught:
        event(**overrides)
    reason = rejection_reason(caught.value)
    assert reason_part in reason
    for value in overrides.values():
        if isinstance(value, str):
            assert value not in reason


def test_event_hash_ignores_offset_but_not_content() -> None:
    assert event(record_offset=0).event_hash() == event(record_offset=999).event_hash()
    assert event().event_hash() != event(destination_port=23).event_hash()
    assert event().event_hash() != event(timestamp=None).event_hash()


# --- Redaction -------------------------------------------------------------------


def test_sensitive_headers_and_keys_are_redacted() -> None:
    record = {"Authorization": "Bearer abc", "cookie": "sid=1", "password": "hunter2", "username": "alice",
              "nested": {"api_key": "k-1", "count_token": 3}, "auth_success": False}
    cleaned, changed, _ = redact_record(record)
    assert changed
    assert cleaned["Authorization"] == cleaned["cookie"] == cleaned["password"] == REDACTED
    assert cleaned["nested"]["api_key"] == REDACTED
    assert cleaned["nested"]["count_token"] == 3  # numbers are not secrets
    assert cleaned["username"] == "alice" and cleaned["auth_success"] is False


def test_suricata_header_lists_are_redacted() -> None:
    record = {"http": {"request_headers": [{"name": "Cookie", "value": "sid=9"}, {"name": "Host", "value": "x"}]}}
    cleaned, changed, _ = redact_record(record)
    assert changed
    assert cleaned["http"]["request_headers"] == [{"name": "Cookie", "value": REDACTED}, {"name": "Host", "value": "x"}]


def test_url_query_secrets_and_long_queries() -> None:
    assert redact_url("/login?user=bob&password=hunter2") == "/login?user=bob&password=***"
    assert redact_url("/a?token=x&page=2") == "/a?token=***&page=2"
    assert redact_url("/plain/path?q=1") == "/plain/path?q=1"  # untouched when nothing sensitive
    long = redact_url("/s?q=" + "a" * 1000)
    assert long.endswith("...(truncated)") and len(long) < 300


def test_payloads_dropped_unless_kept_as_signature_evidence() -> None:
    record = {"payload": "x" * 2000, "payload_printable": "GET /", "alert": {"signature_id": 1}}
    dropped, changed, kept = redact_record(record, keep_payload=False)
    assert "payload" not in dropped and "payload_printable" not in dropped and changed and not kept
    retained, _, kept = redact_record(record, keep_payload=True)
    assert kept and len(retained["payload"].encode()) == MAX_PAYLOAD_BYTES


def test_clean_record_is_unchanged() -> None:
    record = {"uid": "C1", "id.orig_h": "10.0.0.1", "service": "ssh"}
    cleaned, changed, kept = redact_record(record)
    assert cleaned == record and not changed and not kept


# --- Envelope and agent base -------------------------------------------------------


class EchoIn(BaseModel):
    value: int


class EchoOut(BaseModel):
    doubled: int


class EchoAgent(BaseAgent[EchoIn, EchoOut]):
    name = "echo_test"
    version = "0.0.1"
    input_model = EchoIn
    output_model = EchoOut

    def run(self, data: EchoIn, session: Session, execution_id: uuid.UUID) -> EchoOut:
        if data.value < 0:
            raise AgentError("negative values are refused")
        if data.value == 13:
            raise RuntimeError("secret detail that must not reach the envelope")
        return EchoOut(doubled=data.value * 2)

    def evidence_refs(self, data: EchoIn, output: EchoOut | None) -> list[str]:
        return [f"value:{data.value}"]


def test_agent_success_is_recorded_with_hashes(db_session: Session) -> None:
    execution_id = uuid.uuid4()
    message = EchoAgent().execute({"value": 21}, db_session, execution_id, input_reference="test:21")
    assert message.status == "succeeded" and message.payload == {"doubled": 42}
    assert message.execution_id == execution_id and message.sender_agent == "echo_test"
    assert message.evidence_refs == ["value:21"]
    record = db_session.scalars(select(AgentExecution).where(AgentExecution.execution_id == execution_id)).one()
    assert record.status is AgentStatus.SUCCEEDED and record.agent_version == "0.0.1"
    assert record.input_hash and record.output_hash and record.execution_time_ms is not None
    assert record.input_reference == "test:21" and record.output["payload"] == {"doubled": 42}


@pytest.mark.parametrize(
    ("data", "expected_error"),
    [({"value": -1}, "negative values are refused"),
     ({"value": "not a number"}, "invalid data at agent boundary: 1 error(s)"),
     ({"value": 13}, "unexpected RuntimeError")],
)
def test_agent_failures_are_recorded_not_raised(db_session: Session, data: dict, expected_error: str) -> None:
    execution_id = uuid.uuid4()
    message = EchoAgent().execute(data, db_session, execution_id)
    assert message.status == "failed" and message.error == expected_error and message.payload == {}
    assert "secret detail" not in message.model_dump_json()
    record = db_session.scalars(select(AgentExecution).where(AgentExecution.execution_id == execution_id)).one()
    assert record.status is AgentStatus.FAILED and record.error_message == expected_error


def test_envelope_rejects_bad_sender_and_status() -> None:
    with pytest.raises(ValidationError):
        AgentMessage(execution_id=uuid.uuid4(), sender_agent="Bad Name", status="succeeded", payload={})
    with pytest.raises(ValidationError):
        AgentMessage(execution_id=uuid.uuid4(), sender_agent="collector", status="maybe", payload={})
