import { useState } from "react";
import { useAuth } from "../auth/AuthContext";
import { Button, Card, ErrorBox, Field, ModeBadge, Notice, Page, StatusBadge, Table, inputClass, useApi, when } from "../components/ui";
import { api, describeError, downloadFile } from "../services/api";

type Job = Record<string, unknown> & { id: number; status: string; data_mode: string; source_type: string; raw_available: boolean };
type Event = Record<string, unknown> & { id: number };
const EXT: Record<string, string> = { pcap: ".pcap,.pcapng,.cap", zeek: ".log,.json,.jsonl,.txt", suricata: ".json,.jsonl,.log", json: ".json,.jsonl" };

export default function Monitoring() {
  const { can } = useAuth();
  const [sourceType, setSourceType] = useState("pcap");
  const [dataMode, setDataMode] = useState("uploaded");
  const [file, setFile] = useState<File | null>(null);
  const [runWorkflow, setRunWorkflow] = useState(true);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [jobFilter, setJobFilter] = useState<number | null>(null);
  const jobs = useApi(() => api.get<{ items: Job[] }>("/events/jobs", { params: { limit: 20 } }).then((r) => r.data.items));
  const events = useApi(() => api.get<{ items: Event[]; total: number }>("/events", { params: { limit: 50, job_id: jobFilter ?? undefined } }).then((r) => r.data), [jobFilter]);

  const upload = async () => {
    if (!file) return;
    setError(null);
    setMessage(null);
    try {
      const response = await api.post("/events/upload", file, {
        params: { source_type: sourceType, filename: file.name, data_mode: dataMode, run_workflow: runWorkflow },
        headers: { "Content-Type": "application/octet-stream" },
      });
      setMessage(`Job ${response.data.job.id} accepted.${runWorkflow ? " The full workflow will run when parsing finishes." : ""}`);
      void jobs.reload();
    } catch (e) {
      setError(describeError(e));
    }
  };
  const runOn = async (job: Job) => {
    setError(null);
    try {
      const response = await api.post("/workflow/run", { data_mode: job.data_mode, job_ids: [job.id] });
      setMessage(`Workflow ${response.data.execution_id}: ${response.data.alerts.length} alert(s) processed.`);
    } catch (e) {
      setError(describeError(e));
    }
  };

  return (
    <Page title="Network Monitoring" subtitle="Upload PCAP, Zeek, Suricata or JSON evidence. Files are checked, parsed in an isolated process, redacted and stored with their hash.">
      {can("analyst") ? (
        <Card title="Upload evidence">
          <div className="grid gap-3 md:grid-cols-5">
            <Field label="Source type">
              <select className={inputClass} value={sourceType} onChange={(e) => setSourceType(e.target.value)}>
                {["pcap", "zeek", "suricata", "json"].map((t) => <option key={t}>{t}</option>)}
              </select>
            </Field>
            <Field label="Data mode">
              <select className={inputClass} value={dataMode} onChange={(e) => setDataMode(e.target.value)}>
                {["uploaded", "historical", "demo"].map((m) => <option key={m}>{m}</option>)}
              </select>
            </Field>
            <Field label="File">
              <input className={inputClass} type="file" accept={EXT[sourceType]} onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            </Field>
            <label className="flex items-center gap-2 self-end text-sm text-slate-300">
              <input type="checkbox" checked={runWorkflow} onChange={(e) => setRunWorkflow(e.target.checked)} /> run the full workflow
            </label>
            <div className="self-end"><Button onClick={() => void upload()} disabled={!file}>Upload</Button></div>
          </div>
          <p className="mt-2 text-xs text-slate-500">Mark sample files as "demo". Limits: PCAP 200 MB, logs 100 MB, 10 uploads per hour.</p>
        </Card>
      ) : <Notice>Viewers can see jobs and events; uploading needs the analyst role.</Notice>}
      {message && <Notice>{message}</Notice>}
      <ErrorBox message={error ?? jobs.error ?? events.error} />
      <Card title="Ingestion jobs">
        <Table rows={jobs.data} onRow={(j) => setJobFilter(j.id)} columns={[
          { key: "id", header: "Job" }, { key: "original_filename", header: "File" }, { key: "source_type", header: "Type" },
          { key: "data_mode", header: "Mode", render: (j) => <ModeBadge mode={j.data_mode} /> },
          { key: "status", header: "Status", render: (j) => <StatusBadge value={j.status} /> },
          { key: "accepted_count", header: "Accepted" }, { key: "rejected_count", header: "Rejected" },
          { key: "error_message", header: "Error" }, { key: "created_at", header: "Uploaded", render: (j) => when(j.created_at as string) },
          { key: "actions", header: "", render: (j) => (
            <div className="flex gap-2" onClick={(e) => e.stopPropagation()}>
              {can("analyst") && j.status === "completed" && <Button tone="secondary" onClick={() => void runOn(j)}>Run workflow</Button>}
              {can("analyst") && j.raw_available && <Button tone="secondary" onClick={() => void downloadFile(`/events/jobs/${j.id}/raw`, `job-${j.id}`)}>Raw</Button>}
            </div>) },
        ]} />
      </Card>
      <Card title={`Events${jobFilter ? ` of job ${jobFilter}` : ""} (${events.data?.total ?? 0})`}>
        {jobFilter && <button className="mb-2 text-sm text-sky-300" onClick={() => setJobFilter(null)}>Show all jobs</button>}
        <Table rows={events.data?.items} columns={[
          { key: "id", header: "#" }, { key: "event_type", header: "Type" },
          { key: "timestamp", header: "Event time", render: (e) => e.timestamp ? when(e.timestamp as string) : "no original time" },
          { key: "source_ip", header: "Source" }, { key: "destination_ip", header: "Destination" },
          { key: "destination_port", header: "Port" }, { key: "protocol", header: "Proto" },
          { key: "data_mode", header: "Mode", render: (e) => <ModeBadge mode={e.data_mode as string} /> },
          { key: "redacted", header: "Redacted" },
        ]} />
      </Card>
    </Page>
  );
}
