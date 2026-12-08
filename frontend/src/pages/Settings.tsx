import { useAuth } from "../auth/AuthContext";
import { Button, Card, ErrorBox, Json, Notice, Page, StatusBadge, Table, useApi } from "../components/ui";
import { api, describeError } from "../services/api";
import { useState } from "react";

type User = Record<string, unknown> & { id: number; username: string; role: string; is_active: boolean };

export default function Settings() {
  const { can, user: me } = useAuth();
  const [error, setError] = useState<string | null>(null);
  type Service = Record<string, unknown> & { name: string; status: string; detail: string; latency_ms: number | null };
  const health = useApi(() => api.get<{ status: string; services: Service[] }>("/system/health").then((r) => r.data));
  const weights = useApi(() => api.get<Record<string, unknown>>("/trust/weights").then((r) => r.data), [], false);
  const knowledge = useApi(() => api.get<Record<string, unknown>>("/knowledge/status").then((r) => r.data), [], false);
  const users = useApi(() => can("admin") ? api.get<{ items: User[] }>("/auth/users", { params: { limit: 100 } }).then((r) => r.data.items) : Promise.resolve(null), [], false);
  const act = async (fn: () => Promise<unknown>) => { setError(null); try { await fn(); await users.reload(); } catch (e) { setError(describeError(e)); } };
  return (
    <Page title="Settings" subtitle="System health, trust weights and detection settings. Trust weights, priors, rules and the decision policy are versioned files; a change needs a new version (see the README).">
      <ErrorBox message={error ?? health.error} />
      <Card title="System health">
        <Table rows={(health.data?.services ?? []).map((s, i) => ({ id: i, ...s }))} columns={[
          { key: "name", header: "Service" }, { key: "status", header: "Status", render: (r) => <StatusBadge value={r.status} /> },
          { key: "latency_ms", header: "Latency (ms)" }, { key: "detail", header: "Detail" }]} />
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title={`Trust weights ${String(weights.data?.version ?? "")}`}>
          <Notice>Weights, source priors and thresholds come from backend/app/trust/trust.yaml. Any change must also change its version; used versions never change. Phase 6 calibrates them.</Notice>
          <div className="mt-3"><Json value={{ weights: weights.data?.weights, source_reliability: weights.data?.source_reliability, thresholds: weights.data?.thresholds }} /></div>
        </Card>
        <Card title="Knowledge base (ChromaDB)">
          <p className="mb-2 text-sm"><StatusBadge value={knowledge.data?.available ? "available" : "unavailable"} /> {String(knowledge.data?.reason ?? "")}</p>
          <Json value={knowledge.data} />
        </Card>
      </div>
      {can("admin") && (
        <Card title="Users (admin)">
          <Table rows={users.data} columns={[
            { key: "username", header: "User" }, { key: "email", header: "Email" }, { key: "role", header: "Role", render: (u) => (
              <select className="rounded bg-slate-950 px-2 py-1 text-sm" value={u.role} disabled={u.id === me?.id}
                      onChange={(e) => void act(() => api.patch(`/auth/users/${u.id}/role`, { role: e.target.value }))}>
                {["viewer", "analyst", "admin"].map((r) => <option key={r}>{r}</option>)}</select>) },
            { key: "is_active", header: "Active", render: (u) => <StatusBadge value={u.is_active ? "active" : "deactivated"} /> },
            { key: "act", header: "", render: (u) => u.id === me?.id ? "you" : (
              <Button tone={u.is_active ? "danger" : "secondary"} onClick={() => void act(() => api.post(`/auth/users/${u.id}/${u.is_active ? "deactivate" : "reactivate"}`))}>
                {u.is_active ? "Deactivate" : "Reactivate"}</Button>) },
          ]} />
        </Card>)}
    </Page>
  );
}
