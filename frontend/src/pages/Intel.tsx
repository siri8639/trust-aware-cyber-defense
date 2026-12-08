import { useState } from "react";
import { useAuth } from "../auth/AuthContext";
import { Button, Card, ErrorBox, Field, ModeBadge, Notice, Page, StatusBadge, Table, fmt, inputClass, when } from "../components/ui";
import { api, describeError } from "../services/api";

type Finding = Record<string, unknown> & { provider: string; status: string; mode?: string; verdict?: string };
type Assessment = { reputation: number | null; findings: Finding[]; techniques: Record<string, unknown>[];
  cves: Record<string, unknown>[]; conflicts: string[]; missing: string[]; indicators: Record<string, unknown>[];
  severity_adjustment: Record<string, unknown> | null };

function Findings({ rows }: { rows: Finding[] }) {
  return <Table rows={rows} columns={[
    { key: "provider", header: "Provider" }, { key: "indicator", header: "Indicator" },
    { key: "status", header: "Status", render: (f) => <StatusBadge value={f.status} /> },
    { key: "mode", header: "Mode", render: (f) => f.mode ? <ModeBadge mode={f.mode} /> : "—" },
    { key: "verdict", header: "Verdict" }, { key: "reputation", header: "Reputation", render: (f) => fmt(f.reputation) },
    { key: "fetched_at", header: "Fetched", render: (f) => when(f.fetched_at as string) },
    { key: "stale", header: "Stale" }, { key: "counts_for_trust", header: "Counts for trust" },
    { key: "reason", header: "Reason" },
  ]} />;
}

export default function Intel() {
  const { can } = useAuth();
  const [indicator, setIndicator] = useState("");
  const [cve, setCve] = useState("");
  const [category, setCategory] = useState("port_scan");
  const [alertId, setAlertId] = useState("");
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [cveResult, setCveResult] = useState<Finding | null>(null);
  const [mapping, setMapping] = useState<Record<string, unknown>[] | null>(null);
  const [assessment, setAssessment] = useState<Assessment | null>(null);
  const [error, setError] = useState<string | null>(null);
  const attempt = async (fn: () => Promise<void>) => {
    setError(null);
    try { await fn(); } catch (e) { setError(describeError(e)); }
  };
  if (!can("analyst")) return <Page title="Threat Intelligence"><Notice>Threat intelligence lookups need the analyst role.</Notice></Page>;
  return (
    <Page title="Threat Intelligence" subtitle="VirusTotal, OTX and NVD. Without API keys the mock providers answer, labelled mock; mock results count toward trust only for demo data. Internal addresses are never sent out.">
      <ErrorBox message={error} />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Investigate an address">
          <div className="flex gap-2"><input className={inputClass} placeholder="public IP" value={indicator} onChange={(e) => setIndicator(e.target.value)} />
            <Button disabled={!indicator} onClick={() => void attempt(async () => setFindings((await api.post("/intel/investigate", { indicator })).data.findings))}>Look up</Button></div>
        </Card>
        <Card title="CVE lookup (NVD)">
          <div className="flex gap-2"><input className={inputClass} placeholder="CVE-2021-44228" value={cve} onChange={(e) => setCve(e.target.value)} />
            <Button disabled={!cve} onClick={() => void attempt(async () => setCveResult((await api.get(`/intel/cve/${cve.trim()}`)).data))}>Look up</Button></div>
          {cveResult && <div className="mt-2 text-sm"><StatusBadge value={cveResult.status} /> {cveResult.reason as string}
            <p className="mt-1 text-slate-300">{String((cveResult.details as Record<string, unknown>)?.description ?? "")}</p></div>}
        </Card>
        <Card title="ATT&CK mapping">
          <div className="flex gap-2"><select className={inputClass} value={category} onChange={(e) => setCategory(e.target.value)}>
            {["port_scan", "brute_force", "dos", "ddos", "sql_injection", "malware", "other"].map((c) => <option key={c}>{c}</option>)}</select>
            <Button onClick={() => void attempt(async () => setMapping((await api.get(`/intel/mitre/${category}`, { params: { source: "external" } })).data))}>Show</Button></div>
          {mapping && <ul className="mt-2 space-y-1 text-sm">{mapping.map((t) => <li key={String(t.id)}><b>{String(t.id)}</b> {String(t.name)} <span className="text-slate-500">({String(t.tactic)})</span></li>)}</ul>}
        </Card>
      </div>
      {findings && <Card title="Findings"><Findings rows={findings} /></Card>}
      <Card title="Assess an alert (Threat Analysis agent)">
        <div className="flex gap-2"><Field label="Alert id"><input className={inputClass} value={alertId} onChange={(e) => setAlertId(e.target.value)} /></Field>
          <div className="self-end flex gap-2">
            <Button disabled={!alertId} onClick={() => void attempt(async () => { const r = await api.post(`/intel/assess/${alertId}`); if (r.data.status !== "succeeded") throw new Error(r.data.error); setAssessment(r.data.payload); })}>Assess</Button>
            <Button tone="secondary" disabled={!alertId} onClick={() => void attempt(async () => setAssessment((await api.get(`/intel/assessments/${alertId}`)).data.payload))}>Latest</Button></div></div>
        {assessment && (
          <div className="mt-4 space-y-3 text-sm">
            <p>Reputation: <b>{fmt(assessment.reputation)}</b>{assessment.severity_adjustment && <> · severity {String(assessment.severity_adjustment.from_severity)} → {String(assessment.severity_adjustment.to_severity)}</>}</p>
            <Findings rows={assessment.findings} />
            <p>Techniques: {assessment.techniques.map((t) => `${t.id} ${t.name}`).join(", ") || "none"}</p>
            {assessment.conflicts.length > 0 && <ErrorBox message={assessment.conflicts.join("; ")} />}
            <div><p className="text-slate-400">Missing:</p><ul className="list-disc pl-5 text-slate-300">{assessment.missing.map((m) => <li key={m}>{m}</li>)}</ul></div>
          </div>)}
      </Card>
    </Page>
  );
}
