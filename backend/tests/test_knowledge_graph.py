"""Phase 3.8: knowledge base (ChromaDB, embedded mode), ATT&CK loading, incident memory, Neo4j projection.

ChromaDB runs for real here in embedded mode with the offline `hashing` embeddings. Neo4j cannot
run in this workspace: the projection is checked through a recording driver (the Cypher and its
parameters), and degraded mode through the real driver pointed at an unreachable server.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from app.graph.projection import GraphStore, GraphUnavailable
from app.knowledge.sources import (ATTACK_DOCUMENT, SourceError, check_mapping, chunk_document, load_attack,
                                   load_document, parse_attack, read_manifest, rebuild, retrieve_for_alert)
from app.knowledge.store import KnowledgeStore, KnowledgeUnavailable
from test_detection_agent import ingest, run
from test_intel_agent import alerts_by, assess
from test_monitoring_api import API, Api, make_api, sample_dir  # noqa: F401 - fixtures used by name
from test_response_flow import full_chain

STIX = {"type": "bundle", "objects": [
    {"type": "x-mitre-collection", "x_mitre_version": "18.1"},
    {"type": "attack-pattern", "name": "Brute Force", "description": "Adversaries may guess passwords. (Citation: X)",
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1110"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]},
    {"type": "attack-pattern", "name": "Password Guessing", "description": "Guessing passwords for accounts.",
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1110.001"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]},
    {"type": "attack-pattern", "name": "Old Technique", "description": "Retired.", "revoked": True,
     "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
    {"type": "malware", "name": "not a technique"}]}


@pytest.fixture
def kb(make_settings: Callable[..., Any], tmp_path: Path) -> tuple[Any, KnowledgeStore, Path]:
    settings = make_settings(chroma_mode="embedded", chroma_path=tmp_path / "chroma", embedding_model="hashing",
                             kb_dir=tmp_path / "kb")
    stix = tmp_path / "attack.json"
    stix.write_text(json.dumps(STIX), encoding="utf-8")
    return settings, KnowledgeStore(settings), stix


# --- ATT&CK and documents ---------------------------------------------------------------------


def test_attack_parsing_and_mapping_check(kb) -> None:  # noqa: ANN001
    _, _, stix = kb
    version, index, chunks = parse_attack(stix)
    assert version == "18.1" and set(index) == {"T1110", "T1110.001", "T9999"} and index["T9999"]["retired"]
    assert [section for section, _ in chunks] == ["T1110 Brute Force", "T1110.001 Password Guessing"]
    assert "(Citation" not in chunks[0][1] and "credential-access" in chunks[0][1]
    assert check_mapping(index, {"T1110": "Brute Force", "T1110.001": "Brute Force: Password Guessing"}) == []
    assert check_mapping(index, {"T1234": "x", "T9999": "Old Technique", "T1110": "Phishing"}) == [
        "T1110 is named 'Brute Force' in ATT&CK, 'Phishing' in intel.yaml", "T1234 is not in the ATT&CK data",
        "T9999 is revoked or deprecated"]
    bad = stix.with_name("bad.json")
    bad.write_text("{}", encoding="utf-8")
    with pytest.raises(SourceError, match="not a STIX bundle"):
        parse_attack(bad)


@pytest.mark.skipif(not os.environ.get("TACD_ATTACK_FILE"), reason="set TACD_ATTACK_FILE to the real enterprise-attack.json")
def test_real_attack_data_contains_every_mapped_technique() -> None:
    from app.intel.config import load_intel_config
    _, index, chunks = parse_attack(Path(os.environ["TACD_ATTACK_FILE"]))
    config = load_intel_config()
    mapped = {t.id: t.name for m in config.attack.categories.values()
              for t in (*m.any, *m.external_source, *m.internal_source, *[x for v in m.services.values() for x in v])}
    assert check_mapping(index, mapped) == [] and len(chunks) > 500


def test_document_chunking() -> None:
    text = "Intro line.\n\n# Detection\n\n" + ("Paragraph about analysis. " * 40 + "\n\n") * 3 + "## Containment\n\nBlock it.\n"
    chunks = chunk_document(text)
    assert chunks[0] == ("Introduction", "Intro line.")
    assert [s for s, _ in chunks[1:]] == ["Detection (part 1)", "Detection (part 2)", "Detection (part 3)", "Containment"]
    assert all(len(body) <= 2200 for _, body in chunks)


def test_store_load_lookup_search_and_rebuild(kb, tmp_path: Path) -> None:  # noqa: ANN001
    settings, store, stix = kb
    assert load_attack(settings, store, stix)["chunks"] == 2
    notes = tmp_path / "notes.md"
    notes.write_text("# Detection and Analysis\n\nValidate brute force alerts against authentication logs.\n\n"
                     "# Containment\n\nBlock the attacking address after approval.\n", encoding="utf-8")
    load_document(settings, store, notes, "Local notes", "1", "own work")
    assert store.technique("T1110.001").section == "T1110.001 Password Guessing"
    assert store.technique("T0000") is None
    hits = store.search("brute force authentication", n=3, document=f"!{ATTACK_DOCUMENT}")
    assert hits and {h.document for h in hits} == {"Local notes"}
    result = retrieve_for_alert(store, "brute_force", [{"id": "T1110", "name": "Brute Force"}])
    assert result["status"] == "ok" and result["passages"][0]["match"] == "exact technique id"
    assert result["passages"][0]["licence"].startswith("MITRE ATT&CK terms of use")
    assert {e["document"] for e in read_manifest(settings)} == {ATTACK_DOCUMENT, "Local notes"}
    assert sorted(r["chunks"] for r in rebuild(settings, store)) == [2, 2]
    assert store.status()["kb_chunks"] == 4
    with pytest.raises(SourceError, match="only .txt and .md"):
        load_document(settings, store, stix, "x", "1", "x")


def test_embedding_model_mismatch_and_unreachable_chroma(kb, make_settings: Callable[..., Any],
                                                         tmp_path: Path) -> None:  # noqa: ANN001
    settings, store, stix = kb
    load_attack(settings, store, stix)
    other = KnowledgeStore(settings.model_copy(update={"embedding_model": "minilm"}))
    with pytest.raises(KnowledgeUnavailable, match="kb-rebuild"):
        other.collection("kb_documents")
    down = KnowledgeStore(make_settings(chroma_mode="http", chroma_port=1))
    assert retrieve_for_alert(down, "dos", [])["status"] == "unavailable"
    assert down.status()["available"] is False


# --- Neo4j projection (recording driver) and degraded mode (real driver) -------------------------


class RecordingDriver:
    def __init__(self, answers: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self.queries: list[tuple[str, dict[str, Any]]] = []
        self.answers = answers or {}

    def session(self) -> RecordingDriver:
        return self

    def __enter__(self) -> RecordingDriver:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def run(self, query: str, **params: Any) -> list[Any]:
        self.queries.append((" ".join(query.split()), params))
        rows = next((v for k, v in self.answers.items() if k in query), [])
        return [type("Record", (), {"data": lambda self, r=r: r})() for r in rows]

    def close(self) -> None:
        return None


def test_alert_projection_uses_idempotent_merges(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    brute = alerts_by(api, category="brute_force")[0]
    full_chain(api, brute["id"])
    driver = RecordingDriver()
    graph = GraphStore(api.settings, driver=driver)
    with api.session_factory() as session:
        written = graph.project_alert(session, brute["id"])
    assert written == {"events": 12, "techniques": 2, "indicators": 2, "vulnerabilities": 0, "incident": 1,
                       "response_actions": 2}
    writes = [q for q, _ in driver.queries if not q.startswith("CREATE CONSTRAINT")]
    assert all("MERGE" in q and " CREATE " not in f" {q} " and "DELETE" not in q for q in writes)
    constraints = [q for q, _ in driver.queries if q.startswith("CREATE CONSTRAINT")]
    assert len(constraints) == 10 and all("IF NOT EXISTS" in q for q in constraints)
    params = {k: v for _, p in driver.queries for k, v in p.items()}
    assert params["category"] == "brute_force" and params["mode"] == "demo"
    assert {e["src"] for e in params["events"]} == {"198.51.100.23"} and {e["dst"] for e in params["events"]} == {"10.0.0.22"}
    assert [t["id"] for t in params["techniques"]] == ["T1110", "T1110.001"]
    assert {(i["value"], i["mode"]) for i in params["indicators"]} == {("198.51.100.23", "mock")}
    relationships = " ".join(writes)
    for rel in ("DETECTED", "ASSOCIATED_WITH", "GENERATED", "TARGETS", "USES", "RELATED_TO", "INVESTIGATED",
                "PART_OF", "RESPONDED_TO"):
        assert f":{rel}]" in relationships, rel


def test_agents_use_graph_history_and_degrade_cleanly(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api(neo4j_uri="bolt://127.0.0.1:1")  # nothing listens there: the real driver fails
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    brute = alerts_by(api, category="brute_force")[0]
    result = assess(api, brute["id"]).json()["payload"]
    assert result["graph_history"]["status"] == "unavailable"
    assert "graph history: Neo4j unavailable (degraded mode)" in result["missing"]
    trust = api.client.post(f"{API}/trust/evaluate/{brute['id']}", headers=api.h("ana")).json()["payload"]["result"]
    assert trust["coverage"] == 0.7  # the graph never enters the score
    status = api.client.get(f"{API}/graph/status", headers=api.h("vic")).json()
    assert status["available"] is False and ("unavailable" in status["reason"] or "degraded" in status["reason"])
    blocked = api.client.get(f"{API}/graph/neighbourhood", params={"address": "10.0.0.22"}, headers=api.h("vic"))
    assert blocked.status_code == 503 and blocked.json()["error"]["code"] == "store_unavailable"
    with pytest.raises(GraphUnavailable, match="degraded mode"):
        api.client.app.state.graph_store.run("RETURN 1")  # fails fast while marked down

    linked = [{"value": "198.51.100.23", "verdict": "malicious", "provider": "otx", "mode": "live"}]
    past = [{"incident_id": 7, "status": "closed", "category": "brute_force", "techniques": ["T1110"]}]
    api.client.app.state.graph_store = GraphStore(api.settings, driver=RecordingDriver(
        {"MATCH (ind:Indicator)": linked, "MATCH (:IP": past}))
    result = assess(api, brute["id"]).json()["payload"]
    assert result["graph_history"]["status"] == "ok"
    assert result["graph_history"]["addresses"][0]["linked_indicators"] == linked
    message = api.client.post(f"{API}/trust/evaluate/{brute['id']}", headers=api.h("ana")).json()
    evaluation = api.client.get(f"{API}/trust/evaluations/{message['payload']['evaluation_id']}",
                                headers=api.h("ana")).json()
    assert evaluation["factor_basis"]["_context"]["graph_history"] == {"status": "ok", "past_incidents": past}
    neighbourhood = api.client.get(f"{API}/graph/neighbourhood", params={"address": "nope"}, headers=api.h("vic"))
    assert neighbourhood.status_code == 422


# --- Incident memory and knowledge routes -----------------------------------------------------


def test_incident_memory_and_knowledge_routes(make_api: Callable[..., Api], sample_dir: Path, tmp_path: Path) -> None:
    api = make_api(chroma_mode="embedded", chroma_path=tmp_path / "chroma", embedding_model="hashing",
                   kb_dir=tmp_path / "kb")
    stix = tmp_path / "attack.json"
    stix.write_text(json.dumps(STIX), encoding="utf-8")
    load_attack(api.settings, api.client.app.state.knowledge_store, stix)
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    incidents = []
    for category in ("brute_force", "port_scan"):
        alert = next(a for a in alerts_by(api, category=category) if a["detection_source"] != "suricata")
        incidents.append(full_chain(api, alert["id"])["response"]["payload"]["incident_id"])
    for incident_id in incidents:
        closed = api.client.patch(f"{API}/incidents/{incident_id}/status", json={"status": "closed"},
                                  headers=api.h("ana")).json()
        assert closed["memory"] == "stored"
    similar = api.client.get(f"{API}/incidents/{incidents[0]}/similar", headers=api.h("vic")).json()
    assert [s["incident_id"] for s in similar["similar"]] == [incidents[1]]

    status = api.client.get(f"{API}/knowledge/status", headers=api.h("vic")).json()
    assert status["available"] and status["kb_chunks"] == 2 and status["incident_memory"] == 2
    assert status["manifest"][0]["document"] == ATTACK_DOCUMENT
    brute = alerts_by(api, category="brute_force")[0]
    retrieved = api.client.get(f"{API}/knowledge/alerts/{brute['id']}", headers=api.h("ana")).json()
    assert [p["section"] for p in retrieved["passages"]] == ["T1110 Brute Force", "T1110.001 Password Guessing"]
    assert api.client.get(f"{API}/knowledge/search", params={"q": "password"}, headers=api.h("vic")).status_code == 403
    assert api.client.get(f"{API}/knowledge/search", params={"q": "password"}, headers=api.h("ana")).json()
