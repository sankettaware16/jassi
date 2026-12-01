/** Indicators: search, filters, sortable paginated table, exports. Filters live in the URL. */
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useToast } from "../components/toast";
import { Badge, Button, Empty, ErrorBox, Loading, PageHeader, Pager, ScoreBar, Select, SeverityBadge, StatusPill, TextInput } from "../components/ui";
import { CATEGORIES, IOC_TYPES, label, relTime, SEVERITIES, STATUSES } from "../lib/format";
import type { IocQuery } from "../types";

const PAGE_SIZE = 50;
const SORTS: { key: string; label: string }[] = [
  { key: "value", label: "Indicator" },
  { key: "score", label: "Score" },
  { key: "source_count", label: "Sources" },
  { key: "last_seen", label: "Last seen" },
  { key: "first_seen", label: "First seen" },
];

export function Indicators() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const toast = useToast();
  const id = useId();
  const f = (k: string) => params.get(k) ?? "";
  const page = Math.max(1, Number(params.get("page") ?? 1) || 1);
  const sort = f("sort") || "-score";
  const [q, setQ] = useState(f("q"));
  const [exporting, setExporting] = useState<string | null>(null);
  const urlQ = params.get("q") ?? "";
  useEffect(() => setQ(urlQ), [urlQ]);
  useEffect(() => {
    document.title = "Indicators · Jassi";
  }, []);
  const query: IocQuery = { q: f("q"), type: f("type"), severity: f("severity"), status: f("status") || undefined, source: f("source"), category: f("category"), min_sources: f("min_sources"), new_hours: f("new_hours"), page, page_size: PAGE_SIZE, sort };
  const list = useQuery({ queryKey: ["iocs", query], queryFn: () => api.iocs(query), placeholderData: keepPreviousData });
  const connectors = useQuery({ queryKey: ["connectors"], queryFn: api.connectors, staleTime: 60_000 });
  function set(k: string, v: string) {
    const n = new URLSearchParams(params);
    if (v) n.set(k, v);
    else n.delete(k);
    if (k !== "page") n.delete("page");
    setParams(n, { replace: k !== "page" });
  }
  function toggleSort(key: string) {
    set("sort", sort === `-${key}` ? key : `-${key}`);
  }
  async function exp(fmt: "csv" | "json" | "stix") {
    setExporting(fmt);
    try {
      await api.exportIocs(fmt, { ...query, page: undefined, page_size: undefined });
      toast.ok(`Export (${fmt.toUpperCase()}) downloaded.`);
    } catch (e) {
      toast.error(e, "Export failed");
    } finally {
      setExporting(null);
    }
  }
  const filters = [f("type"), f("severity"), f("status"), f("source"), f("category"), f("q"), f("min_sources"), f("new_hours")].some(Boolean);
  return (
    <>
      <PageHeader
        title="Indicators"
        sub="Every IP, range, domain and URL Jassi knows, scored by how many reliable sources report it. Click a row for the evidence."
        actions={
          <>
            {(["csv", "json", "stix"] as const).map((fmt) => (
              <Button key={fmt} size="sm" busy={exporting === fmt} onClick={() => void exp(fmt)}>
                Export {fmt.toUpperCase()}
              </Button>
            ))}
          </>
        }
      />
      <form
        role="search"
        className="flex flex-col gap-3 rounded-card bg-surface p-4"
        onSubmit={(e) => {
          e.preventDefault();
          set("q", q.trim());
        }}
      >
        <div className="flex gap-2">
          <label htmlFor={`${id}-q`} className="sr-only">
            Search
          </label>
          <TextInput id={`${id}-q`} type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search value, e.g. 185.220.101.4, evil.example or part of a URL" className="flex-1" />
          <Button type="submit" variant="primary">
            Search
          </Button>
        </div>
        {(f("min_sources") || f("new_hours")) && (
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="text-muted">Filtered by:</span>
            {f("min_sources") && (
              <button type="button" className="cursor-pointer rounded-full border-0 bg-surface-2 px-3 py-1 text-xs text-text hover:bg-surface-3" onClick={() => set("min_sources", "")} aria-label="Remove filter reported by 2 or more sources">
                reported by {f("min_sources")}+ sources ✕
              </button>
            )}
            {f("new_hours") && (
              <button type="button" className="cursor-pointer rounded-full border-0 bg-surface-2 px-3 py-1 text-xs text-text hover:bg-surface-3" onClick={() => set("new_hours", "")} aria-label="Remove filter first seen in the last hours">
                first seen in the last {f("new_hours")} h ✕
              </button>
            )}
          </div>
        )}
        <div className="grid grid-cols-2 gap-2 md:grid-cols-5">
          <Select aria-label="Type" value={f("type")} onChange={(e) => set("type", e.target.value)}>
            <option value="">All types</option>
            {IOC_TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </Select>
          <Select aria-label="Severity" value={f("severity")} onChange={(e) => set("severity", e.target.value)}>
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </Select>
          <Select aria-label="Status" value={f("status")} onChange={(e) => set("status", e.target.value)}>
            <option value="">Active</option>
            <option value="all">All statuses</option>
            {STATUSES.filter((s) => s !== "active").map((s) => (
              <option key={s} value={s}>
                {label(s)}
              </option>
            ))}
          </Select>
          <Select aria-label="Source" value={f("source")} onChange={(e) => set("source", e.target.value)}>
            <option value="">All sources</option>
            {(connectors.data ?? [])
              .filter((c) => (c.meta?.category ?? "feed") === "feed")
              .map((c) => (
                <option key={c.id} value={String(c.id)}>
                  {c.name}
                </option>
              ))}
          </Select>
          <Select aria-label="Category" value={f("category")} onChange={(e) => set("category", e.target.value)}>
            <option value="">All categories</option>
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </Select>
        </div>
        {filters && (
          <div>
            <Button size="sm" variant="ghost" onClick={() => setParams(new URLSearchParams(), { replace: true })}>
              Clear filters
            </Button>
          </div>
        )}
      </form>
      {list.isPending && <Loading what="indicators" />}
      {list.isError && <ErrorBox error={list.error} onRetry={() => void list.refetch()} />}
      {list.data && list.data.items.length === 0 && (
        <Empty title={filters ? "Nothing matches these filters" : "No indicators yet"}>
          {filters ? "Try a broader search or clear the filters." : <>Indicators appear after the first feed runs. Check <Link to="/sources">Sources</Link> — use "Run now" to start one immediately.</>}
        </Empty>
      )}
      {list.data && list.data.items.length > 0 && (
        <div className="flex flex-col gap-3">
          <div className="overflow-x-auto rounded-card bg-surface" aria-busy={list.isFetching}>
            <table className="w-full border-collapse text-sm">
              <caption className="sr-only">Indicators</caption>
              <thead>
                <tr>
                  <th scope="col" className="border-b border-border px-3 py-2 text-left text-xs font-medium text-muted">
                    Type
                  </th>
                  {SORTS.slice(0, 1).map((s) => (
                    <SortTh key={s.key} s={s} sort={sort} onSort={toggleSort} />
                  ))}
                  <th scope="col" className="border-b border-border px-3 py-2 text-left text-xs font-medium text-muted">
                    Severity
                  </th>
                  {SORTS.slice(1).map((s) => (
                    <SortTh key={s.key} s={s} sort={sort} onSort={toggleSort} />
                  ))}
                  <th scope="col" className="border-b border-border px-3 py-2 text-left text-xs font-medium text-muted">
                    Categories
                  </th>
                  <th scope="col" className="border-b border-border px-3 py-2 text-left text-xs font-medium text-muted">
                    Status
                  </th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((r) => (
                  <tr key={r.id} className="cursor-pointer border-b border-border last:border-b-0 hover:bg-surface-2" onClick={() => navigate(`/indicators/${r.id}`)}>
                    <td className="px-3 py-2 text-muted">{r.type}</td>
                    <td className="max-w-[28rem] px-3 py-2">
                      <Link to={`/indicators/${r.id}`} className="block truncate font-mono text-[0.8125rem] text-text no-underline hover:underline" title={r.value} onClick={(e) => e.stopPropagation()}>
                        {r.value}
                      </Link>
                    </td>
                    <td className="px-3 py-2">
                      <SeverityBadge severity={r.severity} overridden={!!r.computed_severity && r.computed_severity !== r.severity} />
                    </td>
                    <td className="px-3 py-2">
                      <ScoreBar score={r.score} severity={r.severity} />
                    </td>
                    <td className="px-3 py-2 tabular-nums" title={r.sources?.join(", ")}>
                      {r.source_count}
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap text-muted">{relTime(r.last_seen)}</td>
                    <td className="px-3 py-2 whitespace-nowrap text-muted">{relTime(r.first_seen)}</td>
                    <td className="px-3 py-2">
                      <span className="flex flex-wrap gap-1">
                        {r.categories.slice(0, 3).map((c) => (
                          <Badge key={c}>{c}</Badge>
                        ))}
                        {r.categories.length > 3 && <span className="text-xs text-muted">+{r.categories.length - 3}</span>}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <StatusPill status={r.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={(p) => set("page", String(p))} />
        </div>
      )}
    </>
  );
}

function SortTh({ s, sort, onSort }: { s: { key: string; label: string }; sort: string; onSort: (k: string) => void }) {
  const dir = sort === s.key ? "ascending" : sort === `-${s.key}` ? "descending" : "none";
  return (
    <th scope="col" aria-sort={dir} className="border-b border-border px-3 py-2 text-left text-xs font-medium text-muted">
      <button type="button" className="cursor-pointer border-0 bg-transparent p-0 text-xs font-medium text-muted hover:text-text" onClick={() => onSort(s.key)}>
        {s.label} {dir === "ascending" ? "▲" : dir === "descending" ? "▼" : ""}
      </button>
    </th>
  );
}
