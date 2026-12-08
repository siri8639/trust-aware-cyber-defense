import { useState } from "react";
import { useAuth } from "../auth/AuthContext";
import { Button, Card, ErrorBox, Field, Notice, Page, Table, inputClass, useApi, when } from "../components/ui";
import { api, describeError, downloadFile } from "../services/api";

export default function Reports() {
  const { can } = useAuth();
  const [form, setForm] = useState({ incident_id: "", format: "pdf", redaction_level: "redacted" });
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reports = useApi(() => api.get<Record<string, unknown>[]>("/reports").then((r) => r.data));
  const generate = async () => {
    setError(null);
    try {
      const r = await api.post("/reports", { ...form, incident_id: Number(form.incident_id) });
      const p = r.data.payload;
      setMessage(r.data.status === "succeeded" ? `Report ${p.report_id} generated${p.complete ? "" : ` — incomplete: ${p.missing_parts.join("; ")}`}.` : `Failed: ${r.data.error}`);
      void reports.reload();
    } catch (e) { setError(describeError(e)); }
  };
  return (
    <Page title="Reports" subtitle="Built from stored records only, as JSON, Markdown or PDF. Redacted by default (internal addresses masked, no raw data); full reports need the analyst role. Downloads are audited.">
      <ErrorBox message={error ?? reports.error} />
      {message && <Notice>{message}</Notice>}
      <Card title="Generate">
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Incident id"><input className={inputClass} value={form.incident_id} onChange={(e) => setForm({ ...form, incident_id: e.target.value })} /></Field>
          <Field label="Format"><select className={inputClass} value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value })}>{["pdf", "markdown", "json"].map((f) => <option key={f}>{f}</option>)}</select></Field>
          <Field label="Variant"><select className={inputClass} value={form.redaction_level} onChange={(e) => setForm({ ...form, redaction_level: e.target.value })}>
            <option value="redacted">redacted</option>{can("analyst") && <option value="full">full</option>}</select></Field>
          <Button disabled={!form.incident_id} onClick={() => void generate()}>Generate</Button>
        </div>
      </Card>
      <Card title="Reports">
        <Table rows={reports.data} columns={[
          { key: "id", header: "#" }, { key: "incident_id", header: "Incident" }, { key: "format", header: "Format" },
          { key: "redaction_level", header: "Variant" }, { key: "created_at", header: "Generated", render: (r) => when(r.created_at as string) },
          { key: "content_sha256", header: "SHA-256", render: (r) => <code className="text-xs">{String(r.content_sha256).slice(0, 12)}…</code> },
          { key: "dl", header: "", render: (r) => (r.redaction_level === "full" && !can("analyst")) ? "analyst only" :
            <Button tone="secondary" onClick={() => void downloadFile(`/reports/${r.id}/download`, `report-${r.id}`).catch((e) => setError(describeError(e)))}>Download</Button> },
        ]} />
      </Card>
    </Page>
  );
}
