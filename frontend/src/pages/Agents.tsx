import { useState } from "react";
import { useAuth } from "../auth/AuthContext";
import { Button, Card, ErrorBox, Json, Page, StatusBadge, Table, fmt, useApi, when } from "../components/ui";
import { api, describeError } from "../services/api";

type AgentStatus = Record<string, unknown> & { agent: string; last_status: string | null };
const TITLES: Record<string, string> = { log_collection: "1 · Log Collection", threat_detection: "2 · Threat Detection",
  threat_analysis: "3 · Threat Analysis & Intel", trust_evaluation: "4 · Trust Evaluation", decision: "5 · Decision",
  response: "6 · Response", report_generation: "7 · Report Generation" };

export default function Agents() {
  const { can } = useAuth();
  const [selected, setSelected] = useState<string | null>(null);
  const [replay, setReplay] = useState<unknown>(null);
  const [error, setError] = useState<string | null>(null);
  const agents = useApi(() => api.get<AgentStatus[]>("/system/agents").then((r) => r.data));
  const executions = useApi(() => api.get<Record<string, unknown>[]>("/workflow/executions").then((r) => r.data));
  const detail = useApi(() => selected ? api.get<{ agents: Record<string, unknown>[] }>(`/workflow/executions/${selected}`).then((r) => r.data.agents) : Promise.resolve(null), [selected]);
  return (
    <Page title="Agent Monitoring" subtitle="The seven agents, their recent runs and every workflow execution. Admins can replay an execution to check its trust scores and decisions.">
      <ErrorBox message={error ?? agents.error} />
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {agents.data?.map((a) => (
          <Card key={a.agent} title={TITLES[a.agent] ?? a.agent}>
            <div className="space-y-1 text-sm"><StatusBadge value={a.last_status ?? "never run"} />
              <p className="text-slate-400">Last run: {when(a.last_run_at as string)}</p>
              <p className="text-slate-400">24 h: {fmt(a.runs_24h)} runs, {fmt(a.failures_24h)} failed, avg {fmt(a.average_ms_24h)} ms</p>
              {a.last_error ? <p className="text-xs text-red-300">{String(a.last_error)}</p> : null}</div>
          </Card>))}
      </div>
      <Card title="Workflow executions">
        <Table rows={executions.data} onRow={(r) => { setSelected(String(r.execution_id)); setReplay(null); }} columns={[
          { key: "execution_id", header: "Execution", render: (r) => <code className="text-xs">{String(r.execution_id).slice(0, 8)}</code> },
          { key: "started_at", header: "Started", render: (r) => when(r.started_at as string) },
          { key: "records", header: "Agent records" },
          { key: "failed", header: "Failures", render: (r) => <StatusBadge value={r.failed ? "failed" : "succeeded"} /> },
        ]} />
      </Card>
      {selected && <Card title={`Execution ${selected}`}>
        {can("admin") && <div className="mb-3"><Button onClick={() => void api.get(`/workflow/replay/${selected}`).then((r) => setReplay(r.data)).catch((e) => setError(describeError(e)))}>Replay trust scores and decisions</Button></div>}
        {replay !== null && <Json value={replay} />}
        <Table rows={detail.data} columns={[
          { key: "agent", header: "Agent" }, { key: "input_reference", header: "Input" },
          { key: "status", header: "Status", render: (r) => <StatusBadge value={r.status as string} /> },
          { key: "duration_ms", header: "ms" }, { key: "error", header: "Error" },
          { key: "output_hash", header: "Output hash", render: (r) => <code className="text-xs">{String(r.output_hash ?? "").slice(0, 10)}</code> },
        ]} />
      </Card>}
    </Page>
  );
}
