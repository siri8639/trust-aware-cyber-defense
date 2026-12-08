"""Neo4j knowledge graph: a projection of Postgres (design: "Neo4j graph").

Written with idempotent MERGE, so projecting the same alert twice changes nothing.
  Nodes:          Agent, IP, Event, Alert, Incident, Malware, Technique, Vulnerability, Indicator, ResponseAction
  Relationships:  IP GENERATED Event; Event TARGETS IP; Agent DETECTED Alert; Alert ASSOCIATED_WITH Event;
                  Alert USES Technique; Indicator RELATED_TO IP, Malware or Vulnerability;
                  Agent INVESTIGATED Alert; ResponseAction RESPONDED_TO Incident; Alert PART_OF Incident.
(The design also lists a Host node; the evidence carries addresses, not host names, so targets are IP nodes.)
Every node carries its data mode where one applies. Postgres stays the source of truth: the
graph can be rebuilt by projecting the alerts again.

Degraded mode: when Neo4j cannot be reached, every call raises GraphUnavailable and the
store stops trying for RETRY_AFTER_SECONDS; callers record "graph history unavailable".
"""

from __future__ import annotations

import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import AgentExecution, Alert, Incident, IncidentAlert, NetworkEvent, ResponseAction
from app.models.enums import AgentStatus

RETRY_AFTER_SECONDS = 30.0
MAX_EVENTS_PER_ALERT = 200
CONSTRAINTS = [("IP", "address"), ("Event", "id"), ("Alert", "id"), ("Incident", "id"), ("Technique", "id"),
               ("Agent", "name"), ("Indicator", "value"), ("ResponseAction", "id"), ("Vulnerability", "id"),
               ("Malware", "name")]


class GraphUnavailable(Exception):
    """Neo4j cannot be used right now; the message says why."""


class GraphStore:
    def __init__(self, settings: Settings, driver: Any | None = None) -> None:
        self.settings = settings
        self._driver = driver
        self._down_until = 0.0
        self._constraints_done = False

    def driver(self) -> Any:
        if self._driver is None:
            from neo4j import GraphDatabase
            self._driver = GraphDatabase.driver(
                self.settings.neo4j_uri, auth=(self.settings.neo4j_user, self.settings.neo4j_password.get_secret_value()),
                connection_timeout=self.settings.health_check_timeout_seconds, max_transaction_retry_time=2)
        return self._driver

    def run(self, query: str, **params: Any) -> list[dict[str, Any]]:
        if time.monotonic() < self._down_until:
            raise GraphUnavailable("Neo4j was unreachable moments ago (degraded mode)")
        try:
            with self.driver().session() as session:
                return [record.data() for record in session.run(query, **params)]
        except Exception as error:  # noqa: BLE001 - any driver failure means degraded mode
            self._down_until = time.monotonic() + RETRY_AFTER_SECONDS
            raise GraphUnavailable(f"Neo4j unavailable ({type(error).__name__})") from None

    def ensure_constraints(self) -> None:
        if self._constraints_done:
            return
        for label, key in CONSTRAINTS:
            self.run(f"CREATE CONSTRAINT {label.lower()}_{key} IF NOT EXISTS FOR (n:{label}) REQUIRE n.{key} IS UNIQUE")
        self._constraints_done = True

    def close(self) -> None:
        if self._driver is not None:
            self._driver.close()

    # --- Writing -----------------------------------------------------------------------------

    def project_alert(self, db: Session, alert_id: int) -> dict[str, int]:
        alert = db.get(Alert, alert_id)
        if alert is None:
            raise ValueError(f"alert {alert_id} does not exist")
        self.ensure_constraints()
        evidence = alert.evidence or {}
        mode = evidence.get("data_mode")
        self.run("""MERGE (a:Alert {id: $id})
                    SET a.category = $category, a.severity = $severity, a.detection_confidence = $dc,
                        a.detector = $detector, a.rule = $rule, a.data_mode = $mode, a.status = $status
                    MERGE (agent:Agent {name: 'threat_detection'})
                    MERGE (agent)-[:DETECTED]->(a)""",
                 id=alert.id, category=alert.attack_type.value, severity=alert.severity.value,
                 dc=float(alert.detection_confidence), detector=alert.detector_id, rule=alert.rule_id, mode=mode,
                 status=alert.status.value)

        event_ids = (evidence.get("event_ids") or [])[:MAX_EVENTS_PER_ALERT]
        rows = db.execute(select(NetworkEvent.id, NetworkEvent.event_type, NetworkEvent.timestamp,
                                 NetworkEvent.source_ip, NetworkEvent.destination_ip, NetworkEvent.destination_port)
                          .where(NetworkEvent.id.in_(event_ids))).all()
        events = [{"id": r.id, "type": r.event_type, "ts": r.timestamp.isoformat() if r.timestamp else None,
                   "src": str(r.source_ip) if r.source_ip is not None else None,
                   "dst": str(r.destination_ip) if r.destination_ip is not None else None,
                   "port": r.destination_port, "mode": mode} for r in rows]
        self.run("""UNWIND $events AS ev
                    MERGE (e:Event {id: ev.id})
                    SET e.type = ev.type, e.timestamp = ev.ts, e.destination_port = ev.port, e.data_mode = ev.mode
                    WITH e, ev
                    MATCH (a:Alert {id: $alert_id})
                    MERGE (a)-[:ASSOCIATED_WITH]->(e)
                    FOREACH (_ IN CASE WHEN ev.src IS NULL THEN [] ELSE [1] END |
                        MERGE (s:IP {address: ev.src}) MERGE (s)-[:GENERATED]->(e))
                    FOREACH (_ IN CASE WHEN ev.dst IS NULL THEN [] ELSE [1] END |
                        MERGE (d:IP {address: ev.dst}) MERGE (e)-[:TARGETS]->(d))""",
                 events=events, alert_id=alert.id)

        analysis = db.scalars(select(AgentExecution).where(
            AgentExecution.agent_name == "threat_analysis", AgentExecution.input_reference == f"alert:{alert.id}",
            AgentExecution.status == AgentStatus.SUCCEEDED).order_by(AgentExecution.id.desc()).limit(1)).first()
        techniques, indicators, cves = [], [], []
        if analysis is not None:
            payload = (analysis.output or {}).get("payload") or {}
            techniques = [{"id": t["id"], "name": t["name"], "tactic": t["tactic"]} for t in payload.get("techniques", [])]
            for f in payload.get("findings", []):
                if f.get("status") == "ok" and f.get("verdict") in ("malicious", "suspicious", "clean"):
                    indicators.append({"value": f["indicator"], "provider": f["provider"], "verdict": f["verdict"],
                                       "mode": f.get("mode"), "counts": bool(f.get("counts_for_trust")),
                                       "malware": [m for m in (f.get("details") or {}).get("malware_families", [])][:10]})
            cves = [{"id": c["id"], "score": (c["finding"].get("details") or {}).get("cvss_score")}
                    for c in payload.get("cves", [])]
            self.run("""MATCH (a:Alert {id: $alert_id})
                        MERGE (agent:Agent {name: 'threat_analysis'}) MERGE (agent)-[:INVESTIGATED]->(a)
                        WITH a
                        UNWIND $techniques AS t
                        MERGE (tech:Technique {id: t.id}) SET tech.name = t.name, tech.tactic = t.tactic
                        MERGE (a)-[:USES]->(tech)""", alert_id=alert.id, techniques=techniques)
            self.run("""UNWIND $indicators AS i
                        MERGE (ind:Indicator {value: i.value})
                        SET ind.type = 'ip', ind.last_verdict = i.verdict, ind.last_provider = i.provider,
                            ind.last_mode = i.mode, ind.counts_for_trust = i.counts
                        MERGE (ip:IP {address: i.value}) MERGE (ind)-[:RELATED_TO]->(ip)
                        FOREACH (name IN i.malware | MERGE (m:Malware {name: name}) MERGE (ind)-[:RELATED_TO]->(m))""",
                     indicators=indicators)
            self.run("""UNWIND $cves AS c
                        MERGE (v:Vulnerability {id: c.id}) SET v.cvss_score = c.score
                        MERGE (ind:Indicator {value: c.id}) SET ind.type = 'cve'
                        MERGE (ind)-[:RELATED_TO]->(v)""", cves=cves)

        incident = db.scalars(select(Incident).where(Incident.alert_id == alert.id)).first() or db.scalars(
            select(Incident).join(IncidentAlert, IncidentAlert.incident_id == Incident.id)
            .where(IncidentAlert.alert_id == alert.id)).first()
        actions: list[dict[str, Any]] = []
        if incident is not None:
            actions = [{"id": a.id, "type": a.action_type.value, "target": a.target, "mode": a.mode.value,
                        "execution": a.execution_status.value} for a in db.scalars(
                select(ResponseAction).where(ResponseAction.incident_id == incident.id))]
            self.run("""MATCH (a:Alert {id: $alert_id})
                        MERGE (inc:Incident {id: $incident_id})
                        SET inc.status = $status, inc.name = $name, inc.category = $category
                        MERGE (a)-[:PART_OF]->(inc)
                        WITH inc
                        UNWIND $actions AS r
                        MERGE (ra:ResponseAction {id: r.id})
                        SET ra.type = r.type, ra.target = r.target, ra.mode = r.mode, ra.execution = r.execution
                        MERGE (ra)-[:RESPONDED_TO]->(inc)""",
                     alert_id=alert.id, incident_id=incident.id, status=incident.incident_status.value,
                     name=incident.incident_name, category=incident.attack_type.value, actions=actions)
        return {"events": len(events), "techniques": len(techniques), "indicators": len(indicators),
                "vulnerabilities": len(cves), "incident": 1 if incident is not None else 0, "response_actions": len(actions)}

    # --- Reading -----------------------------------------------------------------------------

    def ip_history(self, address: str, technique_ids: list[str] | None = None,
                   exclude_alert: int | None = None) -> dict[str, Any]:
        """Indicators already linked to an IP, and past incidents involving it (and the techniques)."""
        indicators = self.run("""MATCH (ind:Indicator)-[:RELATED_TO]->(:IP {address: $address})
                                 RETURN ind.value AS value, ind.last_verdict AS verdict, ind.last_provider AS provider,
                                        ind.last_mode AS mode""", address=address)
        incidents = self.run("""MATCH (:IP {address: $address})-[:GENERATED|TARGETS]-(:Event)<-[:ASSOCIATED_WITH]-(a:Alert)
                                      -[:PART_OF]->(inc:Incident)
                                WHERE $exclude IS NULL OR a.id <> $exclude
                                OPTIONAL MATCH (a)-[:USES]->(t:Technique)
                                WITH inc, collect(DISTINCT t.id) AS techniques
                                WHERE size($techniques) = 0 OR any(x IN techniques WHERE x IN $techniques)
                                RETURN DISTINCT inc.id AS incident_id, inc.status AS status, inc.category AS category,
                                       techniques LIMIT 20""",
                             address=address, exclude=exclude_alert, techniques=technique_ids or [])
        return {"address": address, "linked_indicators": indicators, "past_incidents": incidents}

    def neighbourhood(self, address: str, depth: int = 1, limit: int = 100) -> dict[str, Any]:
        depth = max(1, min(depth, 2))
        rows = self.run(f"""MATCH p = (:IP {{address: $address}})-[*1..{depth}]-(n)
                            WITH relationships(p) AS rels LIMIT $limit
                            UNWIND rels AS r
                            RETURN DISTINCT labels(startNode(r))[0] AS from_label, properties(startNode(r)) AS from_node,
                                   type(r) AS relationship,
                                   labels(endNode(r))[0] AS to_label, properties(endNode(r)) AS to_node""",
                        address=address, limit=limit)
        return {"address": address, "depth": depth, "edges": rows}

    def path(self, source: str, target: str) -> dict[str, Any]:
        rows = self.run("""MATCH (a:IP {address: $source}), (b:IP {address: $target}),
                                 p = shortestPath((a)-[*..6]-(b))
                           RETURN [n IN nodes(p) | {label: labels(n)[0], properties: properties(n)}] AS nodes,
                                  [r IN relationships(p) | type(r)] AS relationships""", source=source, target=target)
        return {"source": source, "target": target, "found": bool(rows), **(rows[0] if rows else {})}

    def status(self) -> dict[str, Any]:
        try:
            count = self.run("MATCH (n) RETURN count(n) AS nodes")[0]["nodes"]
            return {"available": True, "nodes": count}
        except GraphUnavailable as error:
            return {"available": False, "reason": str(error)}
