/** Dashboard: KPIs, severity distribution, 14-day ingest, sources and outputs health, DarkWatch. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Button, Card, CardTitle, Empty, ErrorBox, Kpi, Loading, PageHeader, StatusDot, StatusPill } from "../components/ui";
import { useToast } from "../components/toast";
import { cn, label, num, relTime, SEVERITIES } from "../lib/format";
import type { Dashboard as D, HealthRow, SeriesPoint } from "../types";

const SEV_BG: Record<string, string> = { critical: "bg-viz-critical", high: "bg-viz-high", medium: "bg-viz-medium", low: "bg-viz-low", info: "bg-viz-rest" };

function pick(d: D) {
  const bySev = d.totals?.by_severity ?? d.by_severity ?? {};
  const byStatus = d.totals?.by_status ?? d.by_status ?? {};
  const byType = d.totals?.by_type ?? d.by_type ?? {};
  const active = d.totals?.active ?? d.active ?? byStatus.active ?? Object.values(bySev).reduce((a, b) => a + b, 0);
  const cats = d.categories ? d.categories.map((c) => ({ category: c.name, count: c.count })) : Array.isArray(d.top_categories) ? d.top_categories : Object.entries(d.top_categories ?? {}).map(([category, count]) => ({ category, count }));
  return {
    bySev, byType, active, cats,
    multi: d.totals?.multi_source ?? d.multi_source ?? 0,
    new24: d.new_24h ?? 0,
    removed24: d.removed_24h ?? d.expired_24h ?? 0,
    series: (d.series ?? d.ingest_series ?? []).map((p) => ({ ...p, day: p.day ?? p.date ?? "" })),
    sources: d.sources ?? [],
    outputs: d.outputs ?? [],
  };
}

function SeverityBar({ bySev }: { bySev: Record<string, number> }) {
  const total = SEVERITIES.reduce((a, s) => a + (bySev[s] ?? 0), 0);
  return (
    <Card>
      <CardTitle>Active indicators by severity</CardTitle>
      {total === 0 ? (
        <p className="m-0 text-sm text-muted">No active indicators yet.</p>
      ) : (
        <>
          <div className="flex h-3 w-full overflow-hidden rounded-full bg-viz-track" role="img" aria-label={SEVERITIES.map((s) => `${s} ${bySev[s] ?? 0}`).join(", ")}>
            {SEVERITIES.map((s) =>
              bySev[s] ? (
                <Link key={s} to={`/indicators?severity=${s}&status=active`} className={cn(SEV_BG[s], "transition-opacity hover:opacity-70 focus-visible:opacity-70")} style={{ width: `${(bySev[s] / total) * 100}%` }} title={`${s}: ${num(bySev[s])} (${((bySev[s] / total) * 100).toFixed(1)}%). Click to list.`} aria-label={`${s}: ${num(bySev[s])}`} />
              ) : null,
            )}
          </div>
          <ul className="m-0 mt-3 flex list-none flex-wrap gap-x-5 gap-y-1 p-0 text-sm">
            {SEVERITIES.map((s) => (
              <li key={s} className="flex items-center gap-1.5">
                <span className={cn("dot", SEV_BG[s])} aria-hidden="true" />
                <Link to={`/indicators?severity=${s}&status=active`} className="text-text no-underline hover:underline">
                  {s}
                </Link>
                <span className="text-muted tabular-nums">{num(bySev[s])}</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </Card>
  );
}

function IngestChart({ series }: { series: SeriesPoint[] }) {
  const [range, setRange] = useState<7 | 14>(14);
  const [hover, setHover] = useState<number | null>(null);
  const pts = series.slice(-range).map((p) => ({ ...p, day: p.day ?? p.date ?? "" }));
  const max = Math.max(1, ...pts.map((p) => Math.max(p.new, p.removed ?? 0)));
  const W = 560;
  const H = 160;
  const bw = pts.length ? W / pts.length : W;
  return (
    <Card>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <CardTitle>New and removed indicators, last {range} days</CardTitle>
        <span className="flex items-center gap-3 text-xs text-muted">
          <span className="flex gap-1" role="group" aria-label="Time range">
            {([7, 14] as const).map((r) => (
              <button key={r} type="button" onClick={() => { setRange(r); setHover(null); }} aria-pressed={range === r} className={cn("cursor-pointer rounded-full border-0 px-2.5 py-0.5 text-xs", range === r ? "bg-accent text-white" : "bg-surface-2 text-text hover:bg-surface-3")}>
                {r}d
              </button>
            ))}
          </span>
          <span className="flex items-center gap-1.5">
            <span className="dot bg-viz-1" aria-hidden="true" /> new
          </span>
          <span className="flex items-center gap-1.5">
            <span className="dot bg-viz-rest" aria-hidden="true" /> removed
          </span>
        </span>
      </div>
      {pts.length === 0 ? (
        <p className="m-0 text-sm text-muted">No data yet. Bars appear after the first feed runs.</p>
      ) : (
        <svg viewBox={`0 0 ${W} ${H + 22}`} className="mt-2 h-auto w-full" role="img" aria-label={pts.map((p) => `${p.day}: ${p.new} new${p.removed !== undefined ? `, ${p.removed} removed` : ""}`).join("; ")}>
          {[0.25, 0.5, 0.75, 1].map((f) => (
            <line key={f} x1={0} x2={W} y1={H - H * f} y2={H - H * f} className="stroke-viz-grid" strokeWidth={1} />
          ))}
          {pts.map((p, i) => {
            const h = (p.new / max) * (H - 4);
            const hr = ((p.removed ?? 0) / max) * (H - 4);
            const x = i * bw;
            return (
              <g key={p.day} className={cn("bar-col", hover === i && "is-on")} tabIndex={0} role="img" aria-label={`${p.day}: ${num(p.new)} new, ${num(p.removed ?? 0)} removed`} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(i)} onBlur={() => setHover(null)}>
                <rect className="bar-hit fill-transparent" x={x} y={0} width={bw} height={H + 22} rx={4} />
                <rect x={x + bw * 0.12} y={H - h} width={bw * 0.4} height={Math.max(h, p.new ? 1 : 0)} rx={2} className="bar-grow fill-viz-1" />
                <rect x={x + bw * 0.54} y={H - hr} width={bw * 0.32} height={Math.max(hr, p.removed ? 1 : 0)} rx={2} className="bar-grow fill-viz-rest" />
                {(i % 2 === 0 || pts.length <= 7) && (
                  <text x={x + bw / 2} y={H + 16} textAnchor="middle" className="fill-current text-[10px] text-muted">
                    {p.day.slice(5)}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      )}
      {pts.length > 0 && (
        <p className="m-0 mt-1 min-h-5 text-xs text-muted" aria-live="polite">
          {hover !== null && pts[hover]
            ? `${pts[hover].day}: ${num(pts[hover].new)} new, ${num(pts[hover].removed ?? 0)} removed`
            : pts.some((p) => p.new > 0)
              ? `Peak: ${num(max)} per day. Hover a day for details.`
              : ""}
        </p>
      )}
    </Card>
  );
}

function HealthList({ title, rows, kind, empty }: { title: string; rows: HealthRow[]; kind: "source" | "output"; empty: React.ReactNode }) {
  const qc = useQueryClient();
  const toast = useToast();
  const act = useMutation({
    mutationFn: (r: HealthRow) => (kind === "source" ? api.runConnector(r.id) : api.syncOutput(r.id)),
    onSuccess: (_d, r) => {
      toast.ok(kind === "source" ? `${r.name} queued. Results appear in a minute.` : `${r.name} sync started.`);
      window.setTimeout(() => void qc.invalidateQueries({ queryKey: ["dashboard"] }), 4000);
    },
    onError: (e) => toast.error(e, "Could not start it"),
  });
  return (
    <Card>
      <div className="flex items-baseline justify-between">
        <CardTitle>{title}</CardTitle>
        <Link to={kind === "source" ? "/sources" : "/destinations"} className="text-sm">
          Manage
        </Link>
      </div>
      {rows.length === 0 ? (
        <div className="text-sm text-muted">{empty}</div>
      ) : (
        <ul className="m-0 flex list-none flex-col p-0">
          {rows.map((r) => {
            const when = kind === "source" ? r.last_run_at : r.last_sync_at;
            const onDemand = r.category === "enrichment" && r.last_status === "never";
            return (
              <li key={r.id} className="flex flex-col gap-0.5 border-b border-border py-2 last:border-b-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex min-w-0 items-center gap-2">
                    <StatusDot status={r.last_status} enabled={r.enabled} />
                    <span className="truncate font-medium">{r.name}</span>
                  </span>
                  <span className="flex shrink-0 items-center gap-2 text-sm">
                    <span className="text-muted tabular-nums" title={kind === "source" ? "Indicators in the last run" : "Indicators in the last sync"}>
                      {num(r.ioc_count ?? r.last_count)}
                    </span>
                    {r.enabled ? <StatusPill status={r.last_status} text={onDemand ? "on demand" : undefined} /> : <StatusPill status="never" text="off" />}
                    {r.enabled && !onDemand && r.category !== "enrichment" && (
                      <Button size="sm" busy={act.isPending && act.variables?.id === r.id} onClick={() => act.mutate(r)} aria-label={`${kind === "source" ? "Run" : "Sync"} ${r.name} now`}>
                        {kind === "source" ? "Run now" : "Sync now"}
                      </Button>
                    )}
                  </span>
                </div>
                <span className="pl-4 text-xs text-muted">{onDemand ? "look-up when an indicator page opens" : `${kind === "source" ? "last run" : "last sync"} ${relTime(when)}`}</span>
                {r.last_status === "error" && r.last_error && <span className="pl-4 text-xs text-danger">{r.last_error}</span>}
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}

function DarkWatchTile() {
  const s = useQuery({ queryKey: ["dw-summary"], queryFn: api.dwSummary, refetchInterval: 60_000 });
  return (
    <Card>
      <div className="flex items-baseline justify-between">
        <CardTitle>DarkWatch</CardTitle>
        <Link to="/darkwatch" className="text-sm">
          Open
        </Link>
      </div>
      {s.isPending && <Loading what="DarkWatch" />}
      {s.isError && <p className="m-0 text-sm text-muted">DarkWatch summary unavailable.</p>}
      {s.data && (
        <div className="grid grid-cols-3 gap-2 text-center">
          <div>
            <p className="m-0 text-2xl font-semibold tabular-nums text-high">{num(s.data.findings_by_status?.new ?? s.data.new)}</p>
            <p className="m-0 text-xs text-muted">new findings</p>
          </div>
          <div>
            <p className="m-0 text-2xl font-semibold tabular-nums">{num((s.data.findings_by_status?.new ?? 0) + (s.data.findings_by_status?.acknowledged ?? 0))}</p>
            <p className="m-0 text-xs text-muted">open</p>
          </div>
          <div>
            <p className="m-0 text-2xl font-semibold tabular-nums">{num(s.data.assets)}</p>
            <p className="m-0 text-xs text-muted">assets watched</p>
          </div>
          <p className="col-span-3 m-0 text-xs text-muted">last scan {relTime(s.data.last_scan?.started_at)}</p>
        </div>
      )}
    </Card>
  );
}

const NOTICE_KEY = "jassi-default-feeds-notice";

export function Dashboard() {
  const q = useQuery({ queryKey: ["dashboard"], queryFn: api.dashboard, refetchInterval: 15_000 });
  const [noticeGone, setNoticeGone] = useState(() => {
    try {
      return localStorage.getItem(NOTICE_KEY) === "1";
    } catch {
      return false;
    }
  });
  function dismissNotice() {
    setNoticeGone(true);
    try {
      localStorage.setItem(NOTICE_KEY, "1");
    } catch {
      /* the notice just returns next visit */
    }
  }
  useEffect(() => {
    document.title = "Dashboard · Jassi";
  }, []);
  if (q.isPending) return <Loading what="the dashboard" />;
  if (q.isError) return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  const d = pick(q.data);
  const crit = d.bySev.critical ?? 0;
  const high = d.bySev.high ?? 0;
  const feedsOn = d.sources.filter((r) => r.enabled && r.category !== "enrichment").length;
  return (
    <>
      <PageHeader
        title="Dashboard"
        sub="What Jassi collected, how it scored it and where it went. Refreshes every 15 seconds; click any tile, bar or number to see the indicators behind it."
        actions={
          <>
            <span className="text-xs text-muted" aria-live="polite">
              updated {relTime(new Date(q.dataUpdatedAt).toISOString())}
            </span>
            <Button size="sm" busy={q.isFetching} onClick={() => void q.refetch()}>
              Refresh
            </Button>
          </>
        }
      />
      {feedsOn > 0 && !noticeGone && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-card bg-surface p-4 text-sm" role="note">
          <span>
            Data comes from <strong>{feedsOn} free feed{feedsOn === 1 ? "" : "s"}</strong> enabled by default, no API key needed. <Link to="/sources">Manage them in Sources</Link>.
          </span>
          <Button size="sm" onClick={dismissNotice}>
            Got it
          </Button>
        </div>
      )}
      {d.sources.length === 0 && (
        <Empty title="No sources yet" action={<Link to="/sources" className="text-sm">Add sources →</Link>}>
          Add threat-intel sources so Jassi has something to collect. Many free feeds need no key at all.
        </Empty>
      )}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Kpi to="/indicators?status=active" label="Active indicators" value={num(d.active)} hint="being delivered now" />
        <Kpi to="/indicators?severity=critical&status=active" label="Critical" value={num(crit)} tone="critical" hint="block immediately" />
        <Kpi to="/indicators?severity=high&status=active" label="High" value={num(high)} tone="high" hint="strong evidence" />
        <Kpi to="/indicators?min_sources=2&status=active" label="Multi-source" value={num(d.multi)} hint="reported by 2+ sources" tone="info" />
        <Kpi to="/indicators?new_hours=24&status=active&sort=-first_seen" label="New, 24 h" value={num(d.new24)} hint="first seen today" />
        <Kpi to="/indicators?status=expired&sort=-last_seen" label="Removed, 24 h" value={num(d.removed24)} hint="expired or allowlisted" tone="ok" />
      </div>
      <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
        <IngestChart series={d.series} />
        <div className="flex flex-col gap-4">
          <SeverityBar bySev={d.bySev} />
          <Card>
            <CardTitle>Top categories</CardTitle>
            {d.cats.length === 0 ? (
              <p className="m-0 text-sm text-muted">No categories yet.</p>
            ) : (
              <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
                {d.cats.slice(0, 8).map((c) => {
                  const max = d.cats[0]?.count || 1;
                  return (
                    <li key={c.category} className="grid grid-cols-[7rem_1fr_4rem] items-center gap-2 text-sm">
                      <Link to={`/indicators?category=${c.category}&status=active`} className="truncate text-text no-underline hover:underline">
                        {label(c.category)}
                      </Link>
                      <span className="h-1.5 overflow-hidden rounded-full bg-viz-track" aria-hidden="true">
                        <span className="block h-full rounded-full bg-viz-1" style={{ width: `${(c.count / max) * 100}%` }} />
                      </span>
                      <span className="text-right text-muted tabular-nums">{num(c.count)}</span>
                    </li>
                  );
                })}
              </ul>
            )}
          </Card>
        </div>
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <HealthList title="Sources" kind="source" rows={d.sources} empty={<>No sources configured. <Link to="/sources">Add one</Link>.</>} />
        <HealthList title="Destinations" kind="output" rows={d.outputs} empty={<>Nothing is delivered yet. <Link to="/destinations">Connect Elasticsearch or a webhook</Link>.</>} />
        <div className="flex flex-col gap-4">
          <DarkWatchTile />
          {Object.keys(d.byType).length > 0 && (
            <Card>
              <CardTitle>Active by type</CardTitle>
              <dl className="m-0 grid grid-cols-2 gap-x-4 gap-y-1 text-sm">
                {Object.entries(d.byType).map(([t, n]) => (
                  <div key={t} className="contents">
                    <dt>
                      <Link to={`/indicators?type=${t}&status=active`} className="text-muted no-underline hover:text-text hover:underline">
                        {t}
                      </Link>
                    </dt>
                    <dd className="m-0 text-right tabular-nums">{num(n)}</dd>
                  </div>
                ))}
              </dl>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}
