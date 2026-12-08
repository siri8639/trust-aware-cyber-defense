import { useState } from "react";
import { useAuth } from "../auth/AuthContext";
import { Button, Card, ErrorBox, Field, Notice, Page, Table, inputClass, useApi } from "../components/ui";
import { api, describeError } from "../services/api";

type Edge = { from_label: string; from_node: Record<string, unknown>; relationship: string; to_label: string; to_node: Record<string, unknown> };
const nodeName = (label: string, node: Record<string, unknown>) =>
  `${label}: ${String(node.address ?? node.id ?? node.name ?? node.value ?? "?")}`;

function Picture({ edges }: { edges: Edge[] }) {
  const names = Array.from(new Set(edges.flatMap((e) => [nodeName(e.from_label, e.from_node), nodeName(e.to_label, e.to_node)])));
  const size = 520, r = 200, c = size / 2;
  const pos = Object.fromEntries(names.map((n, i) => [n, [c + r * Math.cos((2 * Math.PI * i) / names.length), c + r * Math.sin((2 * Math.PI * i) / names.length)]]));
  return (
    <svg viewBox={`0 0 ${size} ${size}`} className="w-full max-w-xl" role="img" aria-label="graph neighbourhood">
      {edges.map((e, i) => { const a = pos[nodeName(e.from_label, e.from_node)], b = pos[nodeName(e.to_label, e.to_node)];
        return <line key={i} x1={a[0]} y1={a[1]} x2={b[0]} y2={b[1]} className="stroke-slate-600" />; })}
      {names.map((n) => <g key={n}><circle cx={pos[n][0]} cy={pos[n][1]} r="5" className="fill-sky-400" />
        <text x={pos[n][0] + 7} y={pos[n][1] + 4} className="fill-slate-300 text-[10px]">{n}</text></g>)}
    </svg>
  );
}

export default function Graph() {
  const { can } = useAuth();
  const [address, setAddress] = useState("");
  const [target, setTarget] = useState("");
  const [edges, setEdges] = useState<Edge[] | null>(null);
  const [path, setPath] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const status = useApi(() => api.get<{ available: boolean; nodes?: number; reason?: string }>("/graph/status").then((r) => r.data));
  const attempt = async (fn: () => Promise<void>) => { setError(null); try { await fn(); } catch (e) { setError(describeError(e)); } };
  return (
    <Page title="Knowledge Graph" subtitle="Neo4j projection of the stored evidence: IPs, events, alerts, techniques, indicators, incidents and responses.">
      {status.data && !status.data.available && <Notice>Graph unavailable (degraded mode): {status.data.reason}. Graph history is treated as missing by the agents.</Notice>}
      {status.data?.available && <Notice>Neo4j is reachable: {status.data.nodes} nodes.</Notice>}
      <ErrorBox message={error} />
      <Card title="Neighbourhood of an address">
        <div className="flex items-end gap-2">
          <Field label="IP address"><input className={inputClass} value={address} onChange={(e) => setAddress(e.target.value)} /></Field>
          <Button disabled={!address} onClick={() => void attempt(async () => setEdges((await api.get("/graph/neighbourhood", { params: { address, depth: 2 } })).data.edges))}>Show</Button>
        </div>
        {edges && (edges.length ? <div className="mt-3 grid gap-4 lg:grid-cols-2"><Picture edges={edges} />
          <Table rows={edges.map((e, i) => ({ id: i, from: nodeName(e.from_label, e.from_node), rel: e.relationship, to: nodeName(e.to_label, e.to_node) }))}
                 columns={[{ key: "from", header: "From" }, { key: "rel", header: "Relationship" }, { key: "to", header: "To" }]} /></div>
          : <p className="mt-3 text-sm text-slate-500">No nodes linked to this address.</p>)}
      </Card>
      {can("analyst") && <Card title="Path between two addresses">
        <div className="flex items-end gap-2">
          <Field label="From"><input className={inputClass} value={address} onChange={(e) => setAddress(e.target.value)} /></Field>
          <Field label="To"><input className={inputClass} value={target} onChange={(e) => setTarget(e.target.value)} /></Field>
          <Button disabled={!address || !target} onClick={() => void attempt(async () => setPath((await api.get("/graph/path", { params: { source: address, target } })).data))}>Find</Button>
        </div>
        {path && (path.found ? <p className="mt-2 text-sm">{(path.nodes as { label: string; properties: Record<string, unknown> }[]).map((n) => nodeName(n.label, n.properties)).join(" → ")}</p>
          : <p className="mt-2 text-sm text-slate-500">No path within 6 hops.</p>)}
      </Card>}
    </Page>
  );
}
