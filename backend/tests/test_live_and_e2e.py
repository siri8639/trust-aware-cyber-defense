"""Phase 5: WebSocket live events and the upload -> workflow -> report path, end to end."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from starlette.websockets import WebSocketDisconnect

from test_monitoring_api import API, Api, make_api, sample_dir  # noqa: F401 - fixtures used by name


def test_websocket_requires_a_valid_token(make_api: Callable[..., Api]) -> None:
    api = make_api()
    for first in ('{"token": "nope"}', "not json"):
        with api.client.websocket_connect(f"{API}/ws/events") as socket:
            socket.send_text(first)
            try:
                socket.receive_json()
                raise AssertionError("the socket should have been closed")
            except WebSocketDisconnect as closed:
                assert closed.code == 4401


def test_upload_runs_the_whole_workflow_and_streams_events(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    with api.client.websocket_connect(f"{API}/ws/events") as socket:
        socket.send_text(json.dumps({"token": api.tokens["vic"]}))
        assert socket.receive_json() == {"type": "subscribed", "role": "viewer"}
        upload = api.upload("ana", (sample_dir / "ssh.json").read_bytes(), "zeek", "ssh.json",
                            data_mode="demo", run_workflow="true")
        assert upload.status_code == 202
        events: list[dict[str, Any]] = []
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            event = socket.receive_json()
            events.append(event)
            if event["type"] == "workflow_finished":
                break
    kinds = [e["type"] for e in events]
    assert kinds[0] == "job_completed" and kinds[-1] == "workflow_finished"
    assert "alert_created" in kinds and "alert_processed" in kinds
    agents = {e["agent"] for e in events if e["type"] == "agent_finished"}
    assert agents == {"threat_detection", "threat_analysis", "trust_evaluation", "decision", "response",
                      "report_generation"}
    assert all("10.0.0" not in json.dumps(e) for e in events)  # ids and statuses only, never addresses

    incidents = api.client.get(f"{API}/incidents", headers=api.h("vic")).json()["items"]
    assert len(incidents) == 1 and incidents[0]["attack_type"] == "brute_force"
    reports = api.client.get(f"{API}/reports", params={"incident_id": incidents[0]["id"]}, headers=api.h("vic")).json()
    assert len(reports) == 1 and reports[0]["redaction_level"] == "redacted"
    report = api.client.get(f"{API}/reports/{reports[0]['id']}/download", headers=api.h("vic")).json()
    assert report["complete"] is True and report["measures"]["Confidence"] == "Not yet quantified"
    assert "workflow.run" in api.audit()
