import { Link } from "react-router";
import { Bars, Card, ErrorBox, ModeBadge, Page, SeverityBadge, Stat, StatusBadge, Table, fmt, useApi, when } from "../components/ui";
import { api } from "../services/api";

type Summary = { events_by_data_mode: Record<string, number>; alerts_by_data_mode: Record<string, number>;
  alerts_by_status: Record<string, number>; open_incidents: number; pending_approvals: number; reports: number };
type Dist = { attack_categories: Record<string, number>; trust_bands: Record<string, number>; coverage: Record<string, number>;
  severities: Record<string, number>; evaluated_alerts: number };
type Alert = Record<string, unknown> & { id: number; category: string; severity: string; data_mode: string; created_at: string };

const sum = (o?: Record<string, number>) => Object.values(o ?? {}).reduce((a, b) => a + b, 0);

export default function Dashboard() {
  const summary = useApi(() => api.get<Summary>("/dashboard/summary").then((r) => r.data));
  const dist = useApi(() => api.get<Dist>("/dashboard/distributions").then((r) => r.data));
  const trends = useApi(() => api.get<{ alerts: { day: string; count: number }[] }>("/dashboard/trends", { params: { days: 14 } }).then((r) => r.data));
  const alerts = useApi(() => api.get<{ items: Alert[] }>("/detection/alerts", { params: { limit: 8 } }).then((r) => r.data.items));
  const agents = useApi(() => api.get<Record<string, unknown>[]>("/system/agents").then((r) => r.data));
  const perDay: Record<string, number> = {};
  for (const a of trends.data?.alerts ?? []) perDay[a.day] = (perDay[a.day] ?? 0) + a.count;
  const s = summary.data;
  return (
    <Page title="Main Dashboard" subtitle="Every count is split by data mode. Trust score, coverage, confidence, detection confidence and severity are always shown separately.">
      <ErrorBox message={summary.error ?? dist.error} />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Stat label="Events" value={sum(s?.events_by_data_mode)} hint={<ModeSplit data={s?.events_by_data_mode} />} />
        <Stat label="Alerts" value={sum(s?.alerts_by_data_mode)} hint={<ModeSplit data={s?.alerts_by_data_mode} />} />
        <Stat label="Open incidents" value={s?.open_incidents ?? "—"} />
        <Stat label="Awaiting approval" value={s?.pending_approvals ?? "—"} hint="network actions (admin)" />
        <Stat label="Deprioritized — pending review" value={s?.alerts_by_status?.deprioritized_pending_review ?? 0} />
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Attack distribution"><Bars data={dist.data?.attack_categories} /></Card>
        <Card title={`Trust bands (${dist.data?.evaluated_alerts ?? 0} evaluated alerts)`}>
          <Bars data={dist.data?.trust_bands} empty="No trust evaluations yet." />
          <p className="mt-2 text-xs text-slate-500">Coverage below 0.6: {dist.data?.coverage?.["below_0.6"] ?? 0} · Confidence: not yet quantified</p>
        </Card>
        <Card title="Alerts per day (14 days)"><Bars data={perDay} /></Card>
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Recent alerts" className="lg:col-span-2">
          <Table rows={alerts.data} columns={[
            { key: "id", header: "#", render: (a) => <Link className="text-sky-300" to={`/detection?alert=${a.id}`}>{a.id}</Link> },
            { key: "category", header: "Category" },
            { key: "severity", header: "Severity", render: (a) => <SeverityBadge value={a.severity} /> },
            { key: "detection_confidence", header: "Detection confidence", render: (a) => fmt(a.detection_confidence) },
            { key: "detector_id", header: "Detector" },
            { key: "data_mode", header: "Mode", render: (a) => <ModeBadge mode={a.data_mode} /> },
            { key: "created_at", header: "Raised", render: (a) => when(a.created_at) },
          ]} />
        </Card>
        <Card title="Agent activity (24 h)">
          <Table rows={agents.data} columns={[
            { key: "agent", header: "Agent" },
            { key: "last_status", header: "Last", render: (a) => <StatusBadge value={a.last_status as string} /> },
            { key: "runs_24h", header: "Runs" },
            { key: "failures_24h", header: "Failed" },
          ]} />
        </Card>
      </div>
    </Page>
  );
}

function ModeSplit({ data }: { data?: Record<string, number> }) {
  const entries = Object.entries(data ?? {});
  return entries.length ? <>{entries.map(([m, n]) => `${m}: ${n}`).join(" · ")}</> : <>no data</>;
}
