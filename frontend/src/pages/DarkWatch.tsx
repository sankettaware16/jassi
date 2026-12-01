/** Jassi DarkWatch: overview, findings triage, monitored assets. */
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useToast } from "../components/toast";
import { Badge, Button, Card, CardTitle, ConfirmButton, Empty, ErrorBox, Field, Kpi, Loading, PageHeader, Pager, Select, SeverityBadge, StatusPill, TextInput } from "../components/ui";
import { dateTime, label, num, relTime, SEVERITIES } from "../lib/format";
import { useIsAdmin } from "../lib/session";
import type { DwAsset, DwFinding, FindingStatus } from "../types";

const ASSET_KINDS: { kind: DwAsset["kind"]; label: string; hint: string; placeholder: string }[] = [
  { kind: "domain", label: "Domain", hint: "Finds ransomware-leak victims, infostealer logs with your logins, look-alike domains (typosquats) and leaked code mentioning it.", placeholder: "example.com" },
  { kind: "email", label: "Email address", hint: "An executive's or shared mailbox: searched in infostealer and leak sources.", placeholder: "ceo@example.com" },
  { kind: "brand", label: "Brand", hint: "Your company or product name: searched on onion-site indexes and leak sites.", placeholder: "Acme Corp" },
  { kind: "keyword", label: "Keyword", hint: "A project codename or internal term that should never appear publicly.", placeholder: "project-falcon" },
  { kind: "ip", label: "IP address", hint: "Your public IPs: checked against threat-intel and leak mentions.", placeholder: "203.0.113.10" },
];

function useScan() {
  const qc = useQueryClient();
  const toast = useToast();
  return useMutation({
    mutationFn: api.dwScan,
    onSuccess: () => {
      toast.ok("DarkWatch scan queued. New findings appear here and trigger notifications.");
      void qc.invalidateQueries({ queryKey: ["dw-summary"] });
    },
    onError: (e) => toast.error(e, "Could not start the scan"),
  });
}

function FindingRow({ f, compact }: { f: DwFinding; compact?: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const set = useMutation({
    mutationFn: (s: FindingStatus) => api.patchDwFinding(f.id, s),
    onSuccess: (_d, s) => {
      toast.ok(`Finding marked ${label(s)}.`);
      void qc.invalidateQueries({ queryKey: ["dw-findings"] });
      void qc.invalidateQueries({ queryKey: ["dw-summary"] });
    },
    onError: (e) => toast.error(e, "Could not update"),
  });
  const details = Object.entries(f.data ?? {}).filter(([, v]) => v !== null && v !== "" && typeof v !== "object").slice(0, 8);
  return (
    <li className="flex flex-col gap-2 border-b border-border py-3 last:border-b-0">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 flex-col gap-1">
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} />
            <StatusPill status={f.status} />
            <Badge>{f.source}</Badge>
            {f.asset_value && <span className="text-sm text-muted">for {f.asset_value}</span>}
          </span>
          <span className="font-medium break-words">{f.title}</span>
          <span className="text-xs text-muted">
            first seen {relTime(f.first_seen)} · last seen {relTime(f.last_seen)}
            {f.notified_at ? ` · notified ${relTime(f.notified_at)}` : ""}
          </span>
        </div>
        {!compact && (
          <span className="flex flex-wrap gap-1.5">
            {f.status !== "acknowledged" && f.status !== "resolved" && (
              <Button size="sm" busy={set.isPending && set.variables === "acknowledged"} onClick={() => set.mutate("acknowledged")}>
                Acknowledge
              </Button>
            )}
            {f.status !== "resolved" && (
              <Button size="sm" busy={set.isPending && set.variables === "resolved"} onClick={() => set.mutate("resolved")}>
                Resolve
              </Button>
            )}
            {f.status !== "false_positive" && (
              <Button size="sm" variant="ghost" busy={set.isPending && set.variables === "false_positive"} onClick={() => set.mutate("false_positive")}>
                False positive
              </Button>
            )}
            {(f.status === "resolved" || f.status === "false_positive") && (
              <Button size="sm" variant="ghost" onClick={() => set.mutate("new")}>
                Reopen
              </Button>
            )}
          </span>
        )}
      </div>
      {!compact && (details.length > 0 || f.url) && (
        <details className="text-sm">
          <summary className="cursor-pointer text-link">Details</summary>
          <dl className="m-0 mt-2 grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-3 gap-y-1">
            {f.url && (
              <>
                <dt className="text-muted">Link</dt>
                <dd className="m-0 break-all">
                  {f.url.includes(".onion") ? <code>{f.url}</code> : <a href={f.url} target="_blank" rel="noreferrer noopener">{f.url}</a>}
                </dd>
              </>
            )}
            {details.map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-muted">{label(k)}</dt>
                <dd className="m-0 break-words">{String(v)}</dd>
              </div>
            ))}
            <dt className="text-muted">First seen</dt>
            <dd className="m-0">{dateTime(f.first_seen)}</dd>
          </dl>
        </details>
      )}
    </li>
  );
}

export function DarkWatchOverview() {
  const s = useQuery({ queryKey: ["dw-summary"], queryFn: api.dwSummary, refetchInterval: 30_000 });
  const latest = useQuery({ queryKey: ["dw-findings", { page: 1, page_size: 8, status: "" }], queryFn: () => api.dwFindings({ page: 1, page_size: 8 }) });
  const scan = useScan();
  const admin = useIsAdmin();
  useEffect(() => {
    document.title = "DarkWatch · Jassi";
  }, []);
  const d = s.data;
  const st = d?.findings_by_status ?? d?.by_status ?? {};
  const sev = d?.findings_by_severity ?? d?.by_severity ?? {};
  return (
    <>
      <PageHeader
        title="DarkWatch"
        sub="Watches ransomware leak sites, infostealer exposure, onion indexes, look-alike domains and public code leaks for your organisation's assets — and tells you when something appears."
        actions={admin && <Button variant="primary" busy={scan.isPending} onClick={() => scan.mutate()}>Scan now</Button>}
      />
      {s.isPending && <Loading what="DarkWatch" />}
      {s.isError && <ErrorBox error={s.error} onRetry={() => void s.refetch()} />}
      {d && (
        <>
          {(d.assets ?? 0) === 0 && (
            <Empty title="Nothing is watched yet" action={<Link to="/darkwatch/assets">Add your domains and brands →</Link>}>
              Add your company domain first: it is the most useful asset. Then add executives' emails, brand names and project codenames.
            </Empty>
          )}
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <Kpi label="New findings" value={num(st.new)} tone="high" hint="need triage" />
            <Kpi label="Open" value={num((st.new ?? 0) + (st.acknowledged ?? 0))} hint="new + acknowledged" />
            <Kpi label="Critical / high" value={num((sev.critical ?? 0) + (sev.high ?? 0))} tone="critical" hint="open findings" />
            <Kpi label="Assets watched" value={num(d.assets)} hint={`last scan ${relTime(d.last_scan?.started_at)}${d.last_scan?.status === "error" ? " (failed)" : ""}`} />
          </div>
          {d.by_source && d.by_source.length > 0 && (
            <Card>
              <CardTitle>Findings by source</CardTitle>
              <ul className="m-0 flex list-none flex-wrap gap-2 p-0">
                {d.by_source.map(({ source, count }) => (
                  <li key={source}>
                    <Badge>
                      {source}: {num(count)}
                    </Badge>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </>
      )}
      <Card>
        <div className="flex items-baseline justify-between">
          <CardTitle>Latest findings</CardTitle>
          <Link to="/darkwatch/findings" className="text-sm">
            All findings
          </Link>
        </div>
        {latest.isPending && <Loading what="findings" />}
        {latest.data && latest.data.items.length === 0 && <p className="m-0 text-sm text-muted">No findings. That is good news — DarkWatch keeps looking on its schedule.</p>}
        {latest.data && latest.data.items.length > 0 && (
          <ul className="m-0 list-none p-0">
            {latest.data.items.map((f) => (
              <FindingRow key={f.id} f={f} compact />
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}

export function DarkWatchFindings() {
  const [status, setStatus] = useState("new");
  const [severity, setSeverity] = useState("");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const query = { status, severity, q, page, page_size: 25 };
  const list = useQuery({ queryKey: ["dw-findings", query], queryFn: () => api.dwFindings(query), placeholderData: keepPreviousData, refetchInterval: 30_000 });
  useEffect(() => {
    document.title = "Findings · DarkWatch · Jassi";
  }, []);
  return (
    <>
      <PageHeader title="Findings" sub="Triage what DarkWatch found. Acknowledge when someone is on it, resolve when handled, mark false positives so they stay quiet." />
      <div className="flex flex-wrap gap-2 rounded-card bg-surface p-4">
        <Select aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} className="w-44">
          <option value="new">New</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False positive</option>
          <option value="">All</option>
        </Select>
        <Select aria-label="Severity" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }} className="w-40">
          <option value="">All severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </Select>
        <TextInput type="search" aria-label="Search findings" placeholder="Search title…" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} className="max-w-xs" />
      </div>
      {list.isPending && <Loading what="findings" />}
      {list.isError && <ErrorBox error={list.error} onRetry={() => void list.refetch()} />}
      {list.data && list.data.items.length === 0 && <Empty title="No findings match">Change the filters, or add more assets to watch.</Empty>}
      {list.data && list.data.items.length > 0 && (
        <>
          <Card>
            <ul className="m-0 list-none p-0">
              {list.data.items.map((f) => (
                <FindingRow key={f.id} f={f} />
              ))}
            </ul>
          </Card>
          <Pager page={page} pageSize={25} total={list.data.total} onPage={setPage} />
        </>
      )}
    </>
  );
}

export function DarkWatchAssets() {
  const qc = useQueryClient();
  const toast = useToast();
  const admin = useIsAdmin();
  const id = useId();
  const assets = useQuery({ queryKey: ["dw-assets"], queryFn: api.dwAssets });
  const scan = useScan();
  const [kind, setKind] = useState<DwAsset["kind"]>("domain");
  const [value, setValue] = useState("");
  useEffect(() => {
    document.title = "Assets · DarkWatch · Jassi";
  }, []);
  const add = useMutation({
    mutationFn: () => api.addDwAsset(kind, value.trim()),
    onSuccess: () => {
      toast.ok(`${value.trim()} is now watched. Run "Scan now" for immediate results.`);
      setValue("");
      void qc.invalidateQueries({ queryKey: ["dw-assets"] });
      void qc.invalidateQueries({ queryKey: ["dw-summary"] });
    },
    onError: (e) => toast.error(e, "Could not add"),
  });
  const del = useMutation({
    mutationFn: (aid: number) => api.deleteDwAsset(aid),
    onSuccess: () => {
      toast.ok("Asset removed. Its findings are kept.");
      void qc.invalidateQueries({ queryKey: ["dw-assets"] });
    },
    onError: (e) => toast.error(e, "Could not remove"),
  });
  const meta = ASSET_KINDS.find((k) => k.kind === kind)!;
  return (
    <>
      <PageHeader title="Assets" sub="What DarkWatch looks for. Scans run every few hours (Settings → DarkWatch scan interval)." actions={admin && <Button busy={scan.isPending} onClick={() => scan.mutate()}>Scan now</Button>} />
      {admin && (
        <Card>
          <CardTitle>Watch something new</CardTitle>
          <form
            className="grid gap-3 md:grid-cols-[12rem_1fr_auto] md:items-end"
            onSubmit={(e) => {
              e.preventDefault();
              if (!value.trim()) return toast.error(new Error("Enter what to watch."));
              add.mutate();
            }}
          >
            <Field label="Kind" htmlFor={`${id}-k`}>
              <Select id={`${id}-k`} value={kind} onChange={(e) => setKind(e.target.value as DwAsset["kind"])}>
                {ASSET_KINDS.map((k) => (
                  <option key={k.kind} value={k.kind}>
                    {k.label}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Value" htmlFor={`${id}-v`}>
              <TextInput id={`${id}-v`} value={value} onChange={(e) => setValue(e.target.value)} placeholder={meta.placeholder} maxLength={500} />
            </Field>
            <Button type="submit" variant="primary" busy={add.isPending}>
              Add
            </Button>
          </form>
          <p className="m-0 mt-2 text-sm text-muted">{meta.hint}</p>
        </Card>
      )}
      {assets.isPending && <Loading what="assets" />}
      {assets.isError && <ErrorBox error={assets.error} onRetry={() => void assets.refetch()} />}
      {assets.data && assets.data.length === 0 && <Empty title="No assets yet">Start with your main domain (e.g. example.com).</Empty>}
      {assets.data && assets.data.length > 0 && (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {ASSET_KINDS.map((k) => {
            const list = assets.data.filter((a) => a.kind === k.kind);
            if (!list.length) return null;
            return (
              <Card key={k.kind}>
                <CardTitle>
                  {k.label}s <span className="font-normal text-muted">({list.length})</span>
                </CardTitle>
                <ul className="m-0 flex list-none flex-col p-0">
                  {list.map((a) => (
                    <li key={a.id} className="flex items-center justify-between gap-2 border-b border-border py-1.5 last:border-b-0">
                      <span className="min-w-0 truncate font-mono text-[0.8125rem]" title={a.value}>
                        {a.value}
                      </span>
                      {admin && (
                        <ConfirmButton confirmText="Stop watching?" busy={del.isPending && del.variables === a.id} onConfirm={() => del.mutate(a.id)}>
                          Remove
                        </ConfirmButton>
                      )}
                    </li>
                  ))}
                </ul>
              </Card>
            );
          })}
        </div>
      )}
    </>
  );
}
