import { useState } from "react";
import { useAuth } from "../auth/AuthContext";
import { Badge, Button, Card, ErrorBox, Field, Page, Table, fmt, inputClass, useApi, when } from "../components/ui";
import { api, describeError } from "../services/api";

type Evaluation = Record<string, unknown> & { id: number; alert_id: number; trust_score: number | null; coverage: number;
  band: string | null; flags: string[]; factor_basis?: Record<string, { value: number | null; weight: number; basis: unknown; missing_reason: string | null }>; explanation?: string };
const LABELS: Record<string, string> = { source_reliability: "Source reliability", detection_confidence: "Detection confidence",
  historical_detector_precision: "Historical detector precision", source_reputation: "Source reputation",
  agent_consensus: "Agent consensus", evidence_quality: "Evidence quality", information_freshness: "Information freshness" };

export default function Trust() {
  const { can } = useAuth();
  const [selected, setSelected] = useState<number | null>(null);
  const [alertId, setAlertId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const list = useApi(() => api.get<Evaluation[]>("/trust/evaluations", { params: { limit: 100 } }).then((r) => r.data));
  const detail = useApi(() => selected ? api.get<Evaluation>(`/trust/evaluations/${selected}`).then((r) => r.data) : Promise.resolve(null), [selected]);
  const weights = useApi(() => api.get<Record<string, unknown>>("/trust/weights").then((r) => r.data), [], false);
  const sources = useApi(() => api.get<Record<string, unknown>[]>("/trust/sources").then((r) => r.data));
  const evaluate = async () => {
    setError(null);
    try {
      const r = await api.post(`/trust/evaluate/${alertId}`);
      if (r.data.status !== "succeeded") throw new Error(r.data.error);
      setSelected(r.data.payload.evaluation_id);
      void list.reload();
    } catch (e) { setError(describeError(e)); }
  };
  const d = detail.data;
  return (
    <Page title="Trust Evaluation" subtitle="Deterministic weighted score over the factors that have data. Missing factors stay missing with a reason; coverage is shown beside the score; confidence is not yet quantified.">
      <ErrorBox message={error ?? list.error} />
      {can("analyst") && <Card title="Evaluate an alert"><div className="flex items-end gap-2">
        <Field label="Alert id"><input className={inputClass} value={alertId} onChange={(e) => setAlertId(e.target.value)} /></Field>
        <Button disabled={!alertId} onClick={() => void evaluate()}>Evaluate</Button></div></Card>}
      {d && (
        <Card title={`Evaluation ${d.id} · alert ${d.alert_id} · weight set ${String(d.weight_set_version)}`}>
          <div className="mb-3 flex flex-wrap gap-3 text-sm">
            <span>Trust score <b>{fmt(d.trust_score, 2)}</b> ({d.band})</span><span>Coverage <b>{fmt(d.coverage, 2)}</b></span>
            <span>Confidence <b>not yet quantified</b></span>{d.flags.map((f) => <Badge key={f} tone="amber">{f}</Badge>)}
          </div>
          <Table rows={Object.entries(LABELS).map(([key, label]) => ({ id: key, label, ...(d.factor_basis?.[key] ?? {}) })) as Record<string, unknown>[]} columns={[
            { key: "label", header: "Factor" }, { key: "weight", header: "Weight" },
            { key: "value", header: "Value", render: (r) => r.value === null ? <Badge tone="amber">no data</Badge> : fmt(r.value) },
            { key: "missing_reason", header: "Missing because" },
            { key: "basis", header: "Basis", render: (r) => <code className="text-xs text-slate-400">{JSON.stringify(r.basis)?.slice(0, 160)}</code> },
          ]} />
          <pre className="mt-3 whitespace-pre-wrap text-xs text-slate-300">{d.explanation}</pre>
        </Card>
      )}
      <Card title="Evaluations">
        <Table rows={list.data} onRow={(r) => setSelected(r.id)} columns={[
          { key: "id", header: "#" }, { key: "alert_id", header: "Alert" },
          { key: "trust_score", header: "Trust score", render: (r) => fmt(r.trust_score, 2) },
          { key: "coverage", header: "Coverage", render: (r) => fmt(r.coverage, 2) },
          { key: "confidence_status", header: "Confidence", render: () => "not yet quantified" },
          { key: "band", header: "Band" }, { key: "flags", header: "Flags", render: (r) => r.flags.join(", ") || "—" },
          { key: "created_at", header: "Evaluated", render: (r) => when(r.created_at as string) },
        ]} />
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title={`Active weights (${String(weights.data?.version ?? "")}, provisional)`}>
          <Table rows={Object.entries((weights.data?.weights as Record<string, number>) ?? {}).map(([k, v]) => ({ id: k, factor: LABELS[k], weight: v }))} columns={[{ key: "factor", header: "Factor" }, { key: "weight", header: "Weight" }]} />
        </Card>
        <Card title="Detector track record (verified feedback)">
          <Table rows={sources.data} empty="No verified feedback yet; historical precision needs 10 verified outcomes." columns={[
            { key: "detector_id", header: "Detector" }, { key: "rule_id", header: "Rule" }, { key: "rule_version", header: "Version" },
            { key: "true_positives", header: "TP" }, { key: "false_positives", header: "FP" },
            { key: "precision_estimate", header: "Precision", render: (r) => r.precision_estimate === null ? "needs 10 outcomes" : fmt(r.precision_estimate) },
          ]} />
        </Card>
      </div>
    </Page>
  );
}
