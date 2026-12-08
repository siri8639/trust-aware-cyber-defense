"""Phase 3.7: the Report Generation agent and /reports, built from stored incidents."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlalchemy import select

from app.models import Report
from test_detection_agent import ingest, run
from test_intel_agent import alerts_by
from test_monitoring_api import API, Api, make_api, sample_dir  # noqa: F401 - fixtures used by name
from test_response_flow import full_chain

MEASURES = ["Trust score", "Coverage", "Confidence", "Detection confidence", "Severity"]


def generate(api: Api, incident_id: int, fmt: str = "json", level: str = "redacted", who: str = "ana") -> Any:
    return api.client.post(f"{API}/reports", json={"incident_id": incident_id, "format": fmt,
                                                    "redaction_level": level}, headers=api.h(who))


def download(api: Api, report_id: int, who: str = "ana") -> Any:
    return api.client.get(f"{API}/reports/{report_id}/download", headers=api.h(who))


def test_reports_from_a_complete_pipeline(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    brute = alerts_by(api, category="brute_force")[0]
    incident_id = full_chain(api, brute["id"])["response"]["payload"]["incident_id"]

    full = generate(api, incident_id, "json", "full").json()
    assert full["status"] == "succeeded" and full["payload"]["complete"] is True
    doc = json.loads(download(api, full["payload"]["report_id"]).content)
    assert list(doc["measures"]) == MEASURES and doc["measures"]["Confidence"] == "Not yet quantified"
    assert doc["measures"]["Severity"] == "high" and doc["measures"]["Detection confidence"] == 0.9116
    trust = doc["alerts"][0]["trust_evaluation"]
    assert [f["key"] for f in trust["factors"]][0] == "source_reliability" and len(trust["factors"]) == 7
    missing = {f["key"]: f["missing_reason"] for f in trust["factors"] if f["value"] is None}
    assert set(missing) == {"historical_detector_precision", "agent_consensus"} and all(missing.values())
    assert trust["coverage"] == 0.7 and trust["confidence"] == "not yet quantified"
    assert doc["alerts"][0]["decision"]["rule"] == "R7" and doc["data_modes"] == ["demo"]
    assert doc["alerts"][0]["entity"]["destination_ip"] == "10.0.0.22"
    assert doc["provenance"]["ingestion_jobs"][0]["original_filename"] == "ssh.json"

    redacted = generate(api, incident_id, "json", "redacted", who="vic").json()
    red = json.loads(download(api, redacted["payload"]["report_id"], who="vic").content)
    assert red["alerts"][0]["entity"]["destination_ip"] == "10.0.x.x" and "10.0.0.22" not in json.dumps(red)
    assert red["alerts"][0]["entity"]["source_ip"] == "198.51.100.23"  # external addresses stay visible
    assert red["provenance"]["ingestion_jobs"][0]["original_filename"] is None and red["redaction"]

    markdown = download(api, generate(api, incident_id, "markdown").json()["payload"]["report_id"]).text
    assert "## Measures (reported separately)" in markdown and "| Confidence | Not yet quantified |" in markdown
    assert "| Historical detector precision | 0.15 | no data |" in markdown and "rule R7" in markdown

    pdf = generate(api, incident_id, "pdf")
    response = download(api, pdf.json()["payload"]["report_id"])
    assert response.headers["content-type"] == "application/pdf" and response.content.startswith(b"%PDF-")
    assert response.content.rstrip().endswith(b"%%EOF") and len(response.content) > 2000
    if shutil.which("pdftotext"):  # an independent reader opens the file and finds the labelled measures
        pdf_path = api.settings.report_dir / "check.pdf"
        pdf_path.write_bytes(response.content)
        text = subprocess.run(["pdftotext", str(pdf_path), "-"], capture_output=True, text=True, check=True).stdout
        assert "Measures (reported separately)" in text and "Not yet quantified" in text and "R7" in text

    listed = api.client.get(f"{API}/reports", params={"incident_id": incident_id}, headers=api.h("vic")).json()
    assert len(listed) == 4 and {"report.generated", "report.downloaded"} <= set(api.audit())


def test_full_reports_need_analyst_rights_and_files_are_checked(make_api: Callable[..., Api],
                                                                 sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    incident_id = full_chain(api, alerts_by(api, category="brute_force")[0]["id"])["response"]["payload"]["incident_id"]
    assert generate(api, incident_id, "json", "full", who="vic").status_code == 403
    report_id = generate(api, incident_id, "json", "full").json()["payload"]["report_id"]
    assert download(api, report_id, who="vic").status_code == 403
    with api.session_factory() as session:
        path = Path(session.get(Report, report_id).storage_path)
    assert path.parent == api.settings.report_dir
    path.write_bytes(path.read_bytes() + b" ")
    tampered = download(api, report_id)
    assert (tampered.status_code, tampered.json()["error"]["code"]) == (409, "report_tampered")
    path.unlink()
    assert download(api, report_id).status_code == 404
    assert generate(api, 999999).status_code == 404


def test_incomplete_report_lists_missing_parts(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    alert = alerts_by(api, category="sql_injection")[0]
    incident = api.client.post(f"{API}/incidents", json={"alert_id": alert["id"]}, headers=api.h("ana")).json()
    message = generate(api, incident["id"], "markdown").json()
    assert message["status"] == "succeeded" and message["payload"]["complete"] is False
    assert f"alert {alert['id']}: threat assessment not run" in message["payload"]["missing_parts"]
    assert "no response actions recorded" in message["payload"]["missing_parts"]
    text = download(api, message["payload"]["report_id"]).text
    assert "**Incomplete report.**" in text and "| Trust score | no data |" in text
    with api.session_factory() as session:
        assert session.scalars(select(Report)).one().format.value == "markdown"


def test_internal_addresses_inside_text_are_masked() -> None:
    from app.schemas.monitoring import mask_values
    masked = mask_values({"name": "brute force: 198.51.100.23 -> 10.0.0.22", "notes": [
        "10.0.0.22: internal address", "fd00::1 talked to 2001:db8::5", "v1.2.3.4.5 at 12:30:45, 300.1.1.1"]})
    assert masked == {"name": "brute force: 198.51.100.23 -> 10.0.x.x", "notes": [
        "10.0.x.x: internal address", "fd00:0000:x:x:x:x:x:x talked to 2001:db8::5",
        "v1.2.3.4.5 at 12:30:45, 300.1.1.1"]}
