import { useState } from "react";
import { useSearchParams } from "react-router";
import { useAuth } from "../auth/AuthContext";
import { Bars, Button, Card, ErrorBox, Field, Json, Measures, ModeBadge, Notice, Page, SeverityBadge, StatusBadge, Table, fmt, inputClass, useApi, when } from "../components/ui";
import { api, describeError } from "../services/api";

type Alert = Record<string, unknown> & { id: number; category: string; severity: string; detection_confidence: number; status: string };

export default function Detection() {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const selected = params.get("alert");
  const [filters, setFilters] = useState({ category: "", severity: "", status: "" });
  const [jobIds, setJobIds] = useState("");
  const [mode, setMode] = useState("uploaded");
  const [result, setResult] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const alerts = useApi(() => api.get<{ items: Alert[]; total: number }>("/detection/alerts", {
    params: { limit: 100, ...Object.fromEntries(Object.entries(filters).filter(([, v]) => v)) } }).then((r) => r.data), [filters]);
  const stats = useApi(() => api.get<Record<string, Record<string, number>>>("/detection/statistics").then((r) => r.data));
  const detail = useApi(() => selected ? api.get<Alert>(`/detection/alerts/${selected}`).then((r) => r.data) : Promise.resolve(null), [selected]);
  const trust = useApi(() => selected ? api.get<Record<string, unknown>[]>("/trust/evaluations", { params: { alert_id: selected } }).then((r) => r.data[0] ?? null) : Promise.resolve(null), [selected]);

  const runDetection = async () => {
    setError(null);
    try {
      const ids = jobIds.split(",").map((s) => Number(s.trim())).filter(Boolean);
      const response = await api.post("/detection/run", { data_mode: mode, job_ids: ids });
      const p = response.data.payload;
      setResult(response.data.status === "succeeded" ? `${p.alerts_created} new alert(s), ${p.duplicates_skipped} duplicate(s); complete: ${p.complete ? "yes" : "no — see detector status"}` : `Failed: ${response.data.error}`);
      void alerts.reload();
    } catch (e) {
      setError(describeError(e));
    }
  };
  const a = detail.data;
  return (
    <Page title="Threat Detection" subtitle="Rules with the design's confidence formula, Suricata import and the ML detector. Every value marked provisional is uncalibrated until Phase 6.">
      {can("analyst") && (
        <Card title="Run detection">
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Data mode"><select className={inputClass} value={mode} onChange={(e) => setMode(e.target.value)}>{["uploaded", "historical", "demo", "live"].map((m) => <option key={m}>{m}</option>)}</select></Field>
            <Field label="Job ids (comma-separated)"><input className={inputClass} value={jobIds} onChange={(e) => setJobIds(e.target.value)} placeholder="1, 2, 3" /></Field>
            <Button onClick={() => void runDetection()} disabled={!jobIds.trim()}>Run</Button>
          </div>
          {result && <p className="mt-2 text-sm text-slate-300">{result}</p>}
        </Card>
      )}
      <ErrorBox message={error ?? alerts.error} />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="By category"><Bars data={stats.data?.by_category} /></Card>
        <Card title="By severity"><Bars data={stats.data?.by_severity} /></Card>
        <Card title="By method"><Bars data={stats.data?.by_method} /></Card>
      </div>
      {a && (
        <Card title={`Alert ${a.id}: ${a.category}`}>
          <Measures trust={trust.data?.trust_score as number} coverage={trust.data?.coverage as number} detection={a.detection_confidence} severity={a.severity} />
          <div className="mt-3 grid gap-3 md:grid-cols-2 text-sm">
            <div className="space-y-1">
              <p>Detector: {String(a.detector_id)} {String(a.detector_version)} · rule {String(a.rule_id ?? "—")} v{String(a.rule_version ?? "—")} · {String(a.method)}</p>
              <p>Status: <StatusBadge value={a.status} /> · Mode: <ModeBadge mode={a.data_mode as string} /></p>
              <p>Window: {when(a.window_start as string)} → {when(a.window_end as string)}</p>
              <p>Evidence: {fmt(a.event_count)} events, {fmt(a.evidence_root_count)} independent roots</p>
            </div>
            <div><Json value={{ entity: a.entity, measurement: a.measurement, confidence_basis: a.confidence_basis, severity_basis: a.severity_basis }} /></div>
          </div>
          <button className="mt-2 text-sm text-sky-300" onClick={() => setParams({})}>Close</button>
        </Card>
      )}
      <Card title={`Alerts (${alerts.data?.total ?? 0})`}>
        <div className="mb-3 flex flex-wrap gap-3">
          {([["category", ["port_scan", "brute_force", "dos", "ddos", "sql_injection", "malware", "other"]],
             ["severity", ["low", "medium", "high", "critical"]],
             ["status", ["new", "investigating", "deprioritized_pending_review", "confirmed_true_positive", "confirmed_false_positive", "closed"]]] as const).map(([key, options]) => (
            <select key={key} className={inputClass} value={filters[key]} onChange={(e) => setFilters({ ...filters, [key]: e.target.value })}>
              <option value="">all {key === "status" ? "statuses" : `${key}s`}</option>
              {options.map((o) => <option key={o} value={o}>{o.replaceAll("_", " ")}</option>)}
            </select>
          ))}
        </div>
        {filters.status === "deprioritized_pending_review" && <Notice>Deprioritized alerts are kept unchanged and wait for analyst review; nothing is deleted.</Notice>}
        <Table rows={alerts.data?.items} onRow={(r) => setParams({ alert: String(r.id) })} columns={[
          { key: "id", header: "#" }, { key: "category", header: "Category" },
          { key: "severity", header: "Severity", render: (r) => <SeverityBadge value={r.severity} /> },
          { key: "detection_confidence", header: "Detection confidence", render: (r) => fmt(r.detection_confidence) },
          { key: "method", header: "Method" }, { key: "detector_id", header: "Detector" }, { key: "detection_source", header: "Sensor" },
          { key: "status", header: "Status", render: (r) => <StatusBadge value={r.status} /> },
          { key: "data_mode", header: "Mode", render: (r) => <ModeBadge mode={r.data_mode as string} /> },
        ]} />
      </Card>
    </Page>
  );
}
