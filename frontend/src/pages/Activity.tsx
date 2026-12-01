/** Activity: job runs and the audit log. */
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api } from "../api";
import { Empty, ErrorBox, Loading, PageHeader, Pager, Select, StatusPill, Tabs, TextInput } from "../components/ui";
import { dateTime, duration, relTime } from "../lib/format";

const PAGE = 50;

function statsText(s: Record<string, unknown>): string {
  return Object.entries(s ?? {})
    .filter(([, v]) => typeof v === "number" || typeof v === "string" || typeof v === "boolean")
    .slice(0, 6)
    .map(([k, v]) => `${k.replace(/_/g, " ")}: ${typeof v === "number" ? v.toLocaleString() : String(v)}`)
    .join(" · ");
}

function Runs() {
  const [job, setJob] = useState("");
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const q = useQuery({ queryKey: ["runs", job, status, page], queryFn: () => api.runs({ job, status, page, page_size: PAGE }), refetchInterval: 15_000, placeholderData: keepPreviousData });
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap gap-2">
        <Select aria-label="Job" value={job} onChange={(e) => { setJob(e.target.value); setPage(1); }} className="w-44">
          <option value="">All jobs</option>
          <option value="connector">Source runs</option>
          <option value="output">Destination syncs</option>
          <option value="maintenance">Maintenance</option>
          <option value="darkweb">DarkWatch scans</option>
        </Select>
        <Select aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} className="w-40">
          <option value="">All statuses</option>
          <option value="queued">Queued</option>
          <option value="running">Running</option>
          <option value="ok">OK</option>
          <option value="error">Error</option>
        </Select>
      </div>
      {q.isPending && <Loading what="runs" />}
      {q.isError && <ErrorBox error={q.error} onRetry={() => void q.refetch()} />}
      {q.data && q.data.items.length === 0 && <Empty title="No runs yet">Runs appear as soon as the worker starts a source, a sync or maintenance.</Empty>}
      {q.data && q.data.items.length > 0 && (
        <>
          <div className="overflow-x-auto rounded-card bg-surface">
            <table className="w-full border-collapse text-sm">
              <caption className="sr-only">Job runs</caption>
              <thead>
                <tr className="text-xs text-muted">
                  {["Started", "Job", "Target", "Status", "Duration", "Result"].map((h) => (
                    <th key={h} scope="col" className="border-b border-border px-3 py-2 text-left font-medium">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {q.data.items.map((r) => (
                  <tr key={r.id} className="border-b border-border align-top last:border-b-0">
                    <td className="px-3 py-2 whitespace-nowrap" title={dateTime(r.started_at)}>{relTime(r.started_at)}</td>
                    <td className="px-3 py-2">{r.job}</td>
                    <td className="px-3 py-2">{r.ref_name ?? (r.ref_id ? `#${r.ref_id}` : "—")}</td>
                    <td className="px-3 py-2"><StatusPill status={r.status} /></td>
                    <td className="px-3 py-2 whitespace-nowrap tabular-nums">{duration(r.started_at, r.finished_at)}</td>
                    <td className="max-w-md px-3 py-2">
                      {r.error ? <span className="text-danger">{r.error}</span> : <span className="text-muted">{statsText(r.stats) || "—"}</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager page={page} pageSize={PAGE} total={q.data.total} onPage={setPage} />
        </>
      )}
    </div>
  );
}

function Audit() {
  const [page, setPage] = useState(1);
  const [text, setText] = useState("");
  const q = useQuery({ queryKey: ["audit", page, text], queryFn: () => api.audit({ page, page_size: PAGE, q: text }), refetchInterval: 15_000, placeholderData: keepPreviousData });
  return (
    <div className="flex flex-col gap-3">
      <TextInput type="search" aria-label="Search audit log" placeholder="Search actor, action or target…" value={text} onChange={(e) => { setText(e.target.value); setPage(1); }} className="max-w-sm" />
      {q.isPending && <Loading what="the audit log" />}
      {q.isError && <ErrorBox error={q.error} onRetry={() => void q.refetch()} />}
      {q.data && q.data.items.length === 0 && <Empty title="No audit entries">Every change made by a person (sources, destinations, allowlist, overrides, sign-ins) is recorded here.</Empty>}
      {q.data && q.data.items.length > 0 && (
        <>
          <div className="overflow-x-auto rounded-card bg-surface">
            <table className="w-full border-collapse text-sm">
              <caption className="sr-only">Audit log</caption>
              <thead>
                <tr className="text-xs text-muted">
                  {["When", "Who", "Action", "Target", "Detail"].map((h) => (
                    <th key={h} scope="col" className="border-b border-border px-3 py-2 text-left font-medium">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {q.data.items.map((a) => (
                  <tr key={a.id} className="border-b border-border align-top last:border-b-0">
                    <td className="px-3 py-2 whitespace-nowrap" title={dateTime(a.at)}>{relTime(a.at)}</td>
                    <td className="px-3 py-2">{a.actor}</td>
                    <td className="px-3 py-2 font-mono text-xs">{a.action}</td>
                    <td className="max-w-xs truncate px-3 py-2" title={a.target ?? undefined}>{a.target ?? "—"}</td>
                    <td className="max-w-md px-3 py-2 text-xs text-muted">{statsText(a.detail) || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager page={page} pageSize={PAGE} total={q.data.total} onPage={setPage} />
        </>
      )}
    </div>
  );
}

export function Activity() {
  const [tab, setTab] = useState<"runs" | "audit">("runs");
  useEffect(() => {
    document.title = "Activity · Jassi";
  }, []);
  return (
    <>
      <PageHeader title="Activity" sub="Every job the worker ran, and every change a person made." />
      <Tabs value={tab} onChange={setTab} tabs={[{ value: "runs", label: "Job runs" }, { value: "audit", label: "Audit log" }]} />
      {tab === "runs" ? <Runs /> : <Audit />}
    </>
  );
}
