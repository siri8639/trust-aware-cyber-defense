"""Common behaviour for all seven agents (design: Agent contracts).

Each agent has a fixed name and version, a typed Pydantic input and output,
structured logging and a status record. execute():
  1. validates the input model;
  2. runs the agent;
  3. validates the output model;
  4. wraps it in an AgentMessage envelope;
  5. records an agent_executions row (input/output hashes, status, timing, error).
A failure never raises out of execute(): it returns a "failed" envelope and is
recorded, so the caller (later the LangGraph workflow) can apply rule R0.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, ClassVar, Generic, TypeVar

from pydantic import BaseModel, ValidationError
from sqlalchemy.orm import Session

from app.models import AgentExecution
from app.models.enums import AgentStatus
from app.schemas.messages import AgentMessage

InputT = TypeVar("InputT", bound=BaseModel)
OutputT = TypeVar("OutputT", bound=BaseModel)


def stable_hash(model: BaseModel | dict[str, Any]) -> str:
    data = model.model_dump(mode="json") if isinstance(model, BaseModel) else model
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode("utf-8")).hexdigest()


class AgentError(Exception):
    """An expected agent failure with a safe, user-facing message."""


class BaseAgent(ABC, Generic[InputT, OutputT]):
    name: ClassVar[str]
    version: ClassVar[str]
    input_model: ClassVar[type[BaseModel]]
    output_model: ClassVar[type[BaseModel]]

    def __init__(self) -> None:
        self.logger = logging.getLogger(f"tacd.agents.{self.name}")

    @abstractmethod
    def run(self, data: InputT, session: Session, execution_id: uuid.UUID) -> OutputT:
        """Do the agent's work. Raise AgentError for expected failures."""

    def evidence_refs(self, data: InputT, output: OutputT | None) -> list[str]:
        return []

    def execute(self, data: InputT | dict[str, Any], session: Session,
                execution_id: uuid.UUID | None = None, input_reference: str | None = None) -> AgentMessage:
        execution_id = execution_id or uuid.uuid4()
        started_at = datetime.now(timezone.utc)
        started = time.perf_counter()
        record = AgentExecution(execution_id=execution_id, agent_name=self.name, agent_version=self.version,
                                input_reference=input_reference, status=AgentStatus.RUNNING, started_at=started_at)
        output: OutputT | None = None
        validated: InputT | None = None
        error: str | None = None
        try:
            validated = data if isinstance(data, self.input_model) else self.input_model.model_validate(data)
            record.input_hash = stable_hash(validated)
            session.add(record)
            session.flush()
            output = self.run(validated, session, execution_id)  # type: ignore[arg-type]
            output = self.output_model.model_validate(output.model_dump())  # validate at the boundary
        except ValidationError as exc:
            error = f"invalid data at agent boundary: {exc.error_count()} error(s)"
        except AgentError as exc:
            error = str(exc)[:300]
        except Exception as exc:  # noqa: BLE001 - recorded as a failed execution, never swallowed silently
            self.logger.exception("agent %s failed", self.name)
            error = f"unexpected {type(exc).__name__}"
        finally:
            record.finished_at = datetime.now(timezone.utc)
            record.execution_time_ms = int((time.perf_counter() - started) * 1000)

        status = "succeeded" if error is None else "failed"
        payload = output.model_dump(mode="json") if output is not None else {}
        message = AgentMessage(execution_id=execution_id, sender_agent=self.name, status=status, payload=payload,
                               evidence_refs=self.evidence_refs(validated, output) if validated is not None else [],
                               error=error)
        record.status = AgentStatus.SUCCEEDED if error is None else AgentStatus.FAILED
        record.error_message = error
        record.output = message.model_dump(mode="json")
        record.output_hash = stable_hash(payload)
        if record not in session:
            session.add(record)
        session.flush()
        self.logger.info("agent=%s execution=%s status=%s duration_ms=%s", self.name, execution_id, status,
                         record.execution_time_ms)
        return message
