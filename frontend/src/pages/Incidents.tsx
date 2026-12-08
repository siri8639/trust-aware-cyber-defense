import { useState } from "react";
import { useAuth } from "../auth/AuthContext";
import { Button, Card, ErrorBox, Measures, Page, SeverityBadge, StatusBadge, Table, inputClass, useApi, when } from "../components/ui";
import { api, describeError } from "../services/api";

type Incident = Record<string, unknown> & { id: number; alert_id: number; incident_status: string; severity: string; trust_score: number | null;
  decisions?: Record<string, unknown>[]; actions?: Record<string, unknown>[]; feedback?: Record<string, unknown>[]; alert_ids?: number[]; legal_hold: boolean };
const STATUSES = ["open", "investigating", "contained", "resolved", "closed"];

export default function Incidents() {
  const { can } = useAuth();
  const [status, setStatus] = useState("");
  const [selected, setSelected] = useState<number | null>(null);
  const [comment, setComment] = useState("");
  const [error, setError] = useState<string | null>(null);
  const list = useApi(() => api.get<{ items: Incident[] }>("/incidents", { params: { status: status || undefined } }).then((r) => r.data.items), [status]);
  const detail = useApi(() => selected ? api.get<Incident>(`/incidents/${selected}`).then((r) => r.data) : Promise.resolve(null), [selected]);
  const alert = useApi(() => detail.data ? api.get<Record<string, unknown>>(`/detection/alerts/${detail.data.alert_id}`).then((r) => r.data) : Promise.resolve(null), [detail.data?.alert_id]);
  const trust = useApi(() => detail.data ? api.get<Record<string, unknown>[]>("/trust/evaluations", { params: { alert_id: detail.data.alert_id } }).then((r) => r.data[0] ?? null) : Promise.resolve(null), [detail.data?.alert_id]);
  const similar = useApi(() => selected ? api.get<{ similar: Record<string, unknown>[] }>(`/incidents/${selected}/similar`).then((r) => r.data.similar).catch(() => null) : Promise.resolve(null), [selected], false);
  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try { await fn(); await detail.reload(); await list.reload(); } catch (e) { setError(describeError(e)); }
  };
  const d = detail.data;
  return (
    <Page title="Incident Management" subtitle="Analysts update incidents and give verified feedback; only verified feedback changes a detector's track record.">
      <ErrorBox message={error ?? list.error} />
      {d && (
        <Card title={`Incident ${d.id}: ${String(d.incident_name)}`}>
          <Measures trust={trust.data?.trust_score as number} coverage={trust.data?.coverage as number}
                    detection={alert.data?.detection_confidence as number} severity={d.severity} />
          <div className="mt-3 flex flex-wrap items-center gap-2 text-sm">
            Status <StatusBadge value={d.incident_status} /> · decision {String(d.decision ?? "—")} · alerts {d.alert_ids?.join(", ")}
            {d.legal_hold && <StatusBadge value="legal hold" />}
          </div>
          {can("analyst") && (
            <div className="mt-3 flex flex-wrap gap-2">
              <select className={inputClass} value={d.incident_status} onChange={(e) => void act(() => api.patch(`/incidents/${d.id}/status`, { status: e.target.value }))}>
                {STATUSES.map((s) => <option key={s}>{s}</option>)}
              </select>
              <input className={inputClass} placeholder="comment (optional)" value={comment} onChange={(e) => setComment(e.target.value)} />
              <Button onClick={() => void act(() => api.post(`/incidents/${d.id}/feedback`, { feedback_type: "true_positive", comments: comment || null }))}>Verified: real attack</Button>
              <Button tone="danger" onClick={() => void act(() => api.post(`/incidents/${d.id}/feedback`, { feedback_type: "false_positive", comments: comment || null }))}>Verified: false positive</Button>
              {can("admin") && <Button tone="secondary" onClick={() => void act(() => api.patch(`/incidents/${d.id}/legal-hold`, { legal_hold: !d.legal_hold }))}>{d.legal_hold ? "Release legal hold" : "Legal hold"}</Button>}
            </div>)}
          <div className="mt-4 grid gap-4 lg:grid-cols-3">
            <div><h3 className="mb-1 text-sm text-slate-400">Decisions</h3><Table rows={d.decisions} columns={[{ key: "rule_id", header: "Rule" }, { key: "action", header: "Action" }, { key: "reasons", header: "Reasons", render: (r) => (r.reasons as string[]).join("; ") }]} /></div>
            <div><h3 className="mb-1 text-sm text-slate-400">Response actions</h3><Table rows={d.actions} columns={[{ key: "action_type", header: "Type" }, { key: "target", header: "Target" }, { key: "execution_status", header: "Execution", render: (r) => <StatusBadge value={r.execution_status as string} /> }]} /></div>
            <div><h3 className="mb-1 text-sm text-slate-400">Feedback</h3><Table rows={d.feedback} columns={[{ key: "feedback_type", header: "Verdict" }, { key: "verified", header: "Verified" }, { key: "voided", header: "Voided" }, { key: "created_at", header: "When", render: (r) => when(r.created_at as string) }]} /></div>
          </div>
          <div className="mt-4"><h3 className="mb-1 text-sm text-slate-400">Similar closed incidents</h3>
            {similar.data === null ? <p className="text-sm text-slate-500">Incident memory unavailable (ChromaDB).</p> :
              <Table rows={similar.data} empty="None yet." columns={[{ key: "incident_id", header: "Incident" }, { key: "summary", header: "Summary" }, { key: "distance", header: "Distance" }]} />}</div>
        </Card>
      )}
      <Card title="Incidents">
        <select className={`${inputClass} mb-3`} value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">all statuses</option>{STATUSES.map((s) => <option key={s}>{s}</option>)}
        </select>
        <Table rows={list.data} onRow={(r) => setSelected(r.id)} columns={[
          { key: "id", header: "#" }, { key: "incident_name", header: "Incident" },
          { key: "severity", header: "Severity", render: (r) => <SeverityBadge value={r.severity} /> },
          { key: "trust_score", header: "Trust score" }, { key: "decision", header: "Decision" },
          { key: "incident_status", header: "Status", render: (r) => <StatusBadge value={r.incident_status} /> },
          { key: "updated_at", header: "Updated", render: (r) => when(r.updated_at as string) },
        ]} />
      </Card>
    </Page>
  );
}
