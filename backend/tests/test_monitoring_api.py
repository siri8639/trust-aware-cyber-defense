"""Phase 3.2.5: the /events API end to end (real database, real worker process, real background runner)."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.engine import Engine

from app.collection import samples
from app.config import Settings
from app.core.security import hash_password
from app.database import build_session_factory
from app.main import create_app
from app.models import AuditLog, IngestionJob, User
from app.models.enums import DataMode, JobStatus, SourceType, UserRole

API = "/api/v1"
PASSWORD = "Tidal-Granite-Lantern-42"


@pytest.fixture(scope="module")
def sample_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("samples")
    samples.write_all(folder)
    return folder


class Api:
    def __init__(self, client: TestClient, settings: Settings, engine: Engine) -> None:
        self.client, self.settings, self.engine = client, settings, engine
        self.session_factory = build_session_factory(engine)
        self.tokens = {name: self._login(name) for name in ("vic", "ana", "adm")}

    def _login(self, name: str) -> str:
        response = self.client.post(f"{API}/auth/login", data={"username": name, "password": PASSWORD})
        assert response.status_code == 200, response.text
        return response.json()["access_token"]

    def h(self, who: str, **extra: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.tokens[who]}", **extra}

    def upload(self, who: str, data: bytes, source_type: str, filename: str, **params: Any) -> Any:
        return self.client.post(f"{API}/events/upload", content=data,
                                params={"source_type": source_type, "filename": filename, **params},
                                headers=self.h(who, **{"Content-Type": "application/octet-stream"}))

    def wait(self, job_id: int, timeout: float = 60) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            job = self.client.get(f"{API}/events/jobs/{job_id}", headers=self.h("ana")).json()
            if job["status"] not in ("pending", "processing"):
                return job
            time.sleep(0.1)
        raise AssertionError(f"job {job_id} did not finish")

    def audit(self) -> list[str]:
        with self.session_factory() as session:
            return list(session.scalars(select(AuditLog.action).order_by(AuditLog.id)))


def _offline(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("tests make no outbound requests", request=request)


OFFLINE = httpx.MockTransport(_offline)


@pytest.fixture
def make_api(db_settings: Settings, scratch_database: Callable[..., Engine],
             tmp_path: Path) -> Iterator[Callable[..., Api]]:
    clients: list[TestClient] = []

    def _make(engine: Engine | None = None, **overrides: Any) -> Api:
        engine = engine or scratch_database()
        settings = db_settings.model_copy(update={
            "postgres_db": engine.url.database, "postgres_app_user": None, "postgres_app_password": None,
            "upload_dir": tmp_path / "uploads", "log_dir": tmp_path / "logs", "uploads_per_user_per_hour": 100,
            "report_dir": tmp_path / "reports", "model_dir": tmp_path / "models",
            **overrides})
        with build_session_factory(engine)() as session:
            if session.scalar(select(User).where(User.username == "vic")) is None:
                for name, role in (("vic", UserRole.VIEWER), ("ana", UserRole.ANALYST), ("adm", UserRole.ADMIN)):
                    session.add(User(username=name, email=f"{name}@example.test", role=role,
                                     password_hash=hash_password(PASSWORD)))
                session.commit()
        client = TestClient(create_app(settings), raise_server_exceptions=False)
        client.__enter__()
        client.app.state.intel_transport = OFFLINE  # no real network from tests; intel tests set their own mock
        clients.append(client)
        return Api(client, settings, engine)

    yield _make
    for client in clients:
        client.__exit__(None, None, None)


def test_upload_process_list_and_role_based_views(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    response = api.upload("ana", (sample_dir / "sample_traffic.pcap").read_bytes(), "pcap", "capture.pcap")
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["job"]["status"] == "pending" and body["status_url"].endswith(f"/events/jobs/{body['job']['id']}")
    job = api.wait(body["job"]["id"])
    assert (job["status"], job["accepted_count"], job["rejected_count"]) == ("completed", 45, 0)
    assert job["collection"]["skipped_reasons"] == {"non-IP packet": 1} and job["raw_available"] is True
    assert job["original_filename"] == "capture.pcap" and len(job["file_sha256"]) == 64

    params = {"job_id": job["id"], "limit": 200}
    analyst = api.client.get(f"{API}/events", params=params, headers=api.h("ana")).json()
    viewer = api.client.get(f"{API}/events", params=params, headers=api.h("vic")).json()
    assert analyst["total"] == viewer["total"] == 45
    assert {e["source_ip"] for e in analyst["items"]} >= {"10.0.0.5", "203.0.113.7"}
    viewer_ips = {e["source_ip"] for e in viewer["items"]} | {e["destination_ip"] for e in viewer["items"]}
    assert "10.0.0.5" not in viewer_ips and "10.0.x.x" in viewer_ips and "203.0.113.7" in viewer_ips
    assert all(e["masked"] for e in viewer["items"]) and not any(e["masked"] for e in analyst["items"])
    assert all(e["raw_data"] is None for e in analyst["items"])  # never in lists

    scan = api.client.get(f"{API}/events", params={"ip": "203.0.113.7"}, headers=api.h("ana")).json()
    assert scan["total"] == 30
    assert api.client.get(f"{API}/events", params={"ip": "203.0.113.7"}, headers=api.h("vic")).status_code == 403
    assert api.client.get(f"{API}/events", params={"ip": "nope"}, headers=api.h("ana")).status_code == 422
    page = api.client.get(f"{API}/events", params={"protocol": "ICMP", "limit": 1}, headers=api.h("vic")).json()
    assert page["total"] == 1 and page["items"][0]["metadata"]["icmp_type"] == 8
    assert "events.upload" in api.audit() and "events.ingested" in api.audit()


def test_event_detail_shows_raw_data_only_to_analysts(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    job_id = api.upload("ana", (sample_dir / "eve.json").read_bytes(), "suricata", "eve.json").json()["job"]["id"]
    api.wait(job_id)
    events = api.client.get(f"{API}/events", params={"job_id": job_id}, headers=api.h("ana")).json()["items"]
    http = next(e for e in events if e["event_type"] == "suricata.http")
    full = api.client.get(f"{API}/events/{http['id']}", headers=api.h("ana")).json()
    masked = api.client.get(f"{API}/events/{http['id']}", headers=api.h("vic")).json()
    assert full["raw_data"] is not None and full["redacted"] is True
    assert "Summer2026" not in json.dumps(full)  # redacted before storage
    assert masked["raw_data"] is None and masked["masked"] is True and masked["source_ip"].endswith(".x.x")
    assert api.client.get(f"{API}/events/999999", headers=api.h("ana")).status_code == 404


def test_upload_permissions_and_refusals(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api(max_log_upload_mb=1)
    pcap = (sample_dir / "sample_traffic.pcap").read_bytes()
    assert api.upload("vic", pcap, "pcap", "x.pcap").status_code == 403
    assert api.client.post(f"{API}/events/upload", content=pcap,
                           params={"source_type": "pcap", "filename": "x.pcap"}).status_code == 401

    refused = api.upload("ana", b"GIF89a" + b"\x00" * 64, "pcap", "x.pcap")
    assert (refused.status_code, refused.json()["error"]["code"]) == (422, "file_refused")
    assert api.upload("ana", pcap, "pcap", "x.pcap", data_mode="live").json()["error"]["code"] == "invalid_data_mode"
    assert api.upload("ana", pcap, "nonsense", "x.pcap").status_code == 422
    too_big = api.upload("ana", b"{" + b" " * (1024 * 1024 + 10) + b"}", "json", "big.json")
    assert (too_big.status_code, too_big.json()["error"]["code"]) == (413, "upload_too_large")

    def chunked() -> Iterator[bytes]:  # no Content-Length: only the streaming limit can stop it
        yield b"{"
        for _ in range(20):
            yield b" " * 65_536
        yield b"}"

    streamed = api.client.post(f"{API}/events/upload", content=chunked(),
                               params={"source_type": "json", "filename": "big.json"},
                               headers=api.h("ana", **{"Content-Type": "application/octet-stream"}))
    assert (streamed.status_code, streamed.json()["error"]["code"]) == (413, "upload_too_large")

    jobs = api.client.get(f"{API}/events/jobs", params={"status": "failed"}, headers=api.h("vic")).json()
    assert jobs["total"] == 3 and {j["raw_available"] for j in jobs["items"]} == {False}
    assert api.audit().count("events.upload_refused") == 3
    assert list((api.settings.upload_dir / "incoming").iterdir()) == []


def test_upload_rate_limit(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api(uploads_per_user_per_hour=2)
    data = (sample_dir / "events.json").read_bytes()
    assert api.upload("ana", data, "json", "a.json").status_code == 202
    assert api.upload("ana", data, "json", "b.json").status_code == 202
    limited = api.upload("ana", data, "json", "c.json")
    assert (limited.status_code, limited.json()["error"]["code"]) == (429, "upload_rate_limited")
    assert api.upload("adm", data, "json", "d.json").status_code == 202  # counted per user


def test_json_submission(make_api: Callable[..., Api]) -> None:
    api = make_api(max_json_events=3, max_json_body_mb=1)
    events = [{"event_type": "auth.failure", "timestamp": "2026-11-30T10:00:00Z", "source_ip": "198.51.100.4",
               "destination_ip": "10.0.0.20", "destination_port": 22, "username": "root"},
              {"event_type": "auth.failure", "source_ip": "198.51.100.4"},
              {"event_type": "bad", "source_ip": "999.1.1.1"}]

    def submit(body: Any, content_type: str = "application/json") -> Any:
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        return api.client.post(f"{API}/events", content=raw, headers=api.h("ana", **{"Content-Type": content_type}))

    response = submit({"events": events})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["finished"] is True and result["job"]["status"] == "completed"
    assert (result["job"]["accepted_count"], result["job"]["rejected_count"]) == (2, 1)
    assert result["job"]["collection"]["rejected_reasons"] == {"source_ip: is not a valid IP address": 1}
    assert result["job"]["source_type"] == "json" and result["job"]["data_mode"] == "uploaded"
    stored = api.client.get(f"{API}/events", params={"job_id": result["job"]["id"]}, headers=api.h("ana")).json()
    without_time = [e for e in stored["items"] if not e["original_time_present"]]
    assert len(without_time) == 1 and without_time[0]["timestamp"] is None  # never invented

    assert submit(events * 2).json()["error"]["code"] == "too_many_events"
    assert submit(events, "text/plain").status_code == 415
    assert submit(b"{nope").json()["error"]["code"] == "invalid_json"
    assert submit({"items": []}).status_code == 422
    assert submit(b"[" + b" " * (1024 * 1024) + b"]").json()["error"]["code"] == "body_too_large"
    assert api.client.post(f"{API}/events", json=events, headers=api.h("vic")).status_code == 403


def test_raw_download_and_admin_early_delete(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    data = (sample_dir / "conn.log").read_bytes()
    job_id = api.upload("ana", data, "zeek", "conn.log").json()["job"]["id"]
    api.wait(job_id)

    assert api.client.get(f"{API}/events/jobs/{job_id}/raw", headers=api.h("vic")).status_code == 403
    download = api.client.get(f"{API}/events/jobs/{job_id}/raw", headers=api.h("ana"))
    assert download.status_code == 200 and download.content == data
    assert 'filename="conn.log"' in download.headers["content-disposition"]
    assert download.headers["x-content-type-options"] == "nosniff"
    assert "events.raw_downloaded" in api.audit()

    assert api.client.delete(f"{API}/events/jobs/{job_id}/raw", headers=api.h("ana")).status_code == 403
    deleted = api.client.delete(f"{API}/events/jobs/{job_id}/raw", headers=api.h("adm"))
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["raw_deleted_at"] is not None and deleted.json()["raw_available"] is False
    assert list((api.settings.upload_dir / "raw").iterdir()) == []
    assert api.client.get(f"{API}/events/jobs/{job_id}/raw", headers=api.h("ana")).status_code == 404
    assert api.client.delete(f"{API}/events/jobs/{job_id}/raw", headers=api.h("adm")).status_code == 409
    job = api.client.get(f"{API}/events/jobs/{job_id}", headers=api.h("ana")).json()
    assert job["accepted_count"] == 43 and job["file_sha256"]  # events and hash kept
    assert api.client.get(f"{API}/events", params={"job_id": job_id}, headers=api.h("ana")).json()["total"] == 43
    assert "events.raw_delete_requested" in api.audit()


def test_reprocess_and_startup_recovery(make_api: Callable[..., Api], scratch_database: Callable[..., Engine],
                                        sample_dir: Path) -> None:
    engine = scratch_database()
    api = make_api(engine)
    job_id = api.upload("ana", (sample_dir / "events.json").read_bytes(), "json", "e.json").json()["job"]["id"]
    api.wait(job_id)
    again = api.client.post(f"{API}/events/jobs/{job_id}/reprocess", headers=api.h("ana"))
    assert (again.status_code, again.json()["error"]["code"]) == (409, "job_not_failed")
    assert api.client.post(f"{API}/events/jobs/{job_id}/reprocess", headers=api.h("vic")).status_code == 403

    # A job left "processing" by a stopped server is marked failed at the next start, then reprocessed.
    with api.session_factory() as session:
        stored = api.settings.upload_dir / "raw" / "left-over.json"
        stored.write_bytes((sample_dir / "events.json").read_bytes().replace(b"10.0.0", b"10.9.0"))
        job = IngestionJob(source_type=SourceType.JSON, stored_path=str(stored), file_sha256="0" * 64, size_bytes=1,
                           status=JobStatus.PROCESSING, data_mode=DataMode.UPLOADED)
        session.add(job)
        session.commit()
        stuck_id = job.id
    restarted = make_api(engine)
    job = restarted.client.get(f"{API}/events/jobs/{stuck_id}", headers=restarted.h("ana")).json()
    assert job["status"] == "failed" and job["error_message"].startswith("interrupted")
    assert restarted.client.post(f"{API}/events/jobs/{stuck_id}/reprocess",
                                 headers=restarted.h("ana")).status_code == 202
    assert restarted.wait(stuck_id)["accepted_count"] == 6
    assert "events.reprocess" in restarted.audit()
