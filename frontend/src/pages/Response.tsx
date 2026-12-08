import { useState } from "react";
import { useAuth } from "../auth/AuthContext";
import { Button, Card, ErrorBox, Field, Json, Notice, Page, StatusBadge, Table, inputClass, useApi, when } from "../components/ui";
import { api, describeError } from "../services/api";

type Action = Record<string, unknown> & { id: number; action_type: string; authorization_status: string; execution_status: string };

export default function Response() {
  const { can } = useAuth();
  const [alertId, setAlertId] = useState("");
  const [preview, setPreview] = useState<unknown>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const actions = useApi(() => api.get<Action[]>("/response/actions", { params: { limit: 100 } }).then((r) => r.data));
  const decisions = useApi(() => api.get<Record<string, unknown>[]>("/response/decisions", { params: { limit: 50 } }).then((r) => r.data));
  const policy = useApi(() => api.get<{ policy_version: string; rules: Record<string, unknown>[] }>("/response/policy").then((r) => r.data), [], false);
  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try { await fn(); await actions.reload(); await decisions.reload(); } catch (e) { setError(describeError(e)); }
  };
  const decide = () => act(async () => {
    const r = await api.post(`/response/decide/${alertId}`);
    const d = r.data.decision.payload?.result;
    setMessage(d ? `Rule ${d.rule_id}: ${d.action} (${d.reasons.join("; ")})` : `Decision failed: ${r.data.decision.error}`);
  });
  const pending = actions.data?.filter((a) => a.authorization_status === "pending") ?? [];
  return (
    <Page title="Response Center" subtitle="Simulation is the default. Blocking and isolation run only in authorized mode, after admin approval, inside the lab ranges, never against protected targets, and with an executor configured.">
      <ErrorBox message={error ?? actions.error} />
      {message && <Notice>{message}</Notice>}
      {can("analyst") && <Card title="Decide on an alert"><div className="flex items-end gap-2">
        <Field label="Alert id"><input className={inputClass} value={alertId} onChange={(e) => setAlertId(e.target.value)} /></Field>
        <Button disabled={!alertId} onClick={() => void decide()}>Decide and respond</Button></div></Card>}
      <Card title={`Awaiting admin approval (${pending.length})`}>
        <Table rows={pending} empty="Nothing is waiting for approval." columns={[
          { key: "id", header: "#" }, { key: "action_type", header: "Action" }, { key: "target", header: "Target" },
          { key: "mode", header: "Mode" }, { key: "trust_score", header: "Trust score" },
          { key: "actions", header: "", render: (a) => <div className="flex gap-2">
            {can("analyst") && <Button tone="secondary" onClick={() => void act(async () => setPreview((await api.get(`/response/actions/${a.id}/preview`)).data))}>Preview</Button>}
            {can("admin") && <Button onClick={() => void act(() => api.post(`/response/actions/${a.id}/approve`))}>Approve</Button>}
            {can("admin") && <Button tone="danger" onClick={() => void act(() => api.post(`/response/actions/${a.id}/reject`))}>Reject</Button>}
          </div> },
        ]} />
        {preview !== null && <div className="mt-3"><Json value={preview} /></div>}
      </Card>
      <Card title="Response history">
        <Table rows={actions.data} columns={[
          { key: "id", header: "#" }, { key: "incident_id", header: "Incident" }, { key: "action_type", header: "Action" },
          { key: "target", header: "Target" }, { key: "mode", header: "Mode" },
          { key: "authorization_status", header: "Authorization", render: (a) => <StatusBadge value={a.authorization_status} /> },
          { key: "execution_status", header: "Execution", render: (a) => <StatusBadge value={a.execution_status} /> },
          { key: "created_at", header: "When", render: (a) => when(a.created_at as string) },
        ]} />
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Decisions"><Table rows={decisions.data} columns={[
          { key: "alert_id", header: "Alert" }, { key: "rule_id", header: "Rule" }, { key: "action", header: "Action" },
          { key: "policy_version", header: "Policy" }, { key: "reasons", header: "Reasons", render: (r) => (r.reasons as string[]).join("; ") }]} /></Card>
        <Card title={`Policy ${policy.data?.policy_version ?? ""} (first matching rule wins)`}><Table rows={policy.data?.rules} columns={[
          { key: "id", header: "Rule" }, { key: "when", header: "When", render: (r) => <code className="text-xs">{JSON.stringify(r.when)}</code> },
          { key: "action", header: "Action" }]} /></Card>
      </div>
    </Page>
  );
}
