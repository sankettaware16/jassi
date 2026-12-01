/** One indicator: score breakdown, sightings, enrichment, analyst actions. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import { useToast } from "../components/toast";
import { Badge, Button, Card, CardTitle, ConfirmButton, ErrorBox, Field, Loading, Modal, ScoreBar, Select, SeverityBadge, StatusPill, TextArea, TextInput } from "../components/ui";
import { dateTime, label, relTime, SEVERITIES, TYPE_LABEL } from "../lib/format";
import { useIsAdmin } from "../lib/session";
import type { IocDetail, IocPatch } from "../types";

const pct = (x: number | undefined) => (x === undefined ? "—" : `${Math.round(x * 100)}%`);
const sign = (x: number | undefined) => (x === undefined ? "—" : `${x >= 0 ? "+" : ""}${Math.round(x * 10) / 10}`);

function Breakdown({ ioc }: { ioc: IocDetail }) {
  const b = ioc.score_breakdown ?? {};
  const rows = b.sources ?? [];
  return (
    <Card>
      <CardTitle>Why this score</CardTitle>
      <p className="m-0 mb-3 text-sm text-muted">
        Each source adds evidence = reliability × confidence × freshness. Evidence is combined so every independent source raises the score, plus a bonus for corroboration and the category.
      </p>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="text-xs text-muted">
              <th scope="col" className="border-b border-border px-2 py-1.5 text-left font-medium">Source</th>
              <th scope="col" className="border-b border-border px-2 py-1.5 text-right font-medium">Reliability</th>
              <th scope="col" className="border-b border-border px-2 py-1.5 text-right font-medium">Confidence</th>
              <th scope="col" className="border-b border-border px-2 py-1.5 text-right font-medium">Freshness</th>
              <th scope="col" className="border-b border-border px-2 py-1.5 text-right font-medium">Evidence</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((s, i) => (
              <tr key={`${s.connector}-${i}`} className="border-b border-border">
                <td className="px-2 py-1.5">{s.connector}</td>
                <td className="px-2 py-1.5 text-right tabular-nums">{pct(s.weight)}</td>
                <td className="px-2 py-1.5 text-right tabular-nums">{pct(s.confidence > 1 ? s.confidence / 100 : s.confidence)}</td>
                <td className="px-2 py-1.5 text-right tabular-nums">{pct(s.recency)}</td>
                <td className="px-2 py-1.5 text-right font-medium tabular-nums">{pct(s.evidence)}</td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={5} className="px-2 py-2 text-muted">
                  No breakdown stored yet; it is filled at the next rescore.
                </td>
              </tr>
            )}
          </tbody>
          <tfoot className="text-sm">
            <tr>
              <td colSpan={4} className="px-2 pt-2 text-right text-muted">Combined evidence (base)</td>
              <td className="px-2 pt-2 text-right tabular-nums">{b.base === undefined ? "—" : Math.round(b.base * 10) / 10}</td>
            </tr>
            <tr>
              <td colSpan={4} className="px-2 text-right text-muted">Corroboration bonus ({ioc.source_count} sources)</td>
              <td className="px-2 text-right tabular-nums">{sign(b.corroboration)}</td>
            </tr>
            <tr>
              <td colSpan={4} className="px-2 text-right text-muted">Category bonus</td>
              <td className="px-2 text-right tabular-nums">{sign(b.category)}</td>
            </tr>
            <tr>
              <td colSpan={4} className="px-2 pt-1 text-right font-semibold">Score</td>
              <td className="px-2 pt-1 text-right font-semibold tabular-nums">{b.score ?? ioc.score}</td>
            </tr>
          </tfoot>
        </table>
      </div>
    </Card>
  );
}

function Value({ v }: { v: unknown }) {
  if (v === null || v === undefined || v === "") return <span className="text-muted">—</span>;
  if (typeof v === "object") {
    if (Array.isArray(v) && v.every((x) => typeof x !== "object")) return <span className="break-words">{v.join(", ") || "—"}</span>;
    return <pre className="m-0 max-h-48 overflow-auto rounded-control bg-bg p-2 text-xs whitespace-pre-wrap">{JSON.stringify(v, null, 2)}</pre>;
  }
  if (typeof v === "string" && /^https?:\/\//.test(v)) {
    return (
      <a href={v} target="_blank" rel="noreferrer noopener" className="break-all">
        {v}
      </a>
    );
  }
  return <span className="break-words">{String(v)}</span>;
}

/** Plain-language verdict and summary first, raw provider details last. */
const KEY_ORDER = ["verdict", "summary", "score", "link"];
function keyRank(k: string): number {
  const i = KEY_ORDER.indexOf(k);
  return i >= 0 ? i : k === "details" ? 99 : 50;
}

function Enrichment({ ioc }: { ioc: IocDetail }) {
  const qc = useQueryClient();
  const toast = useToast();
  const enrichable = ioc.type === "ip" || ioc.type === "domain" || ioc.type === "url";
  const q = useQuery({ queryKey: ["enrich", ioc.type, ioc.value], queryFn: () => api.enrich(ioc.type, ioc.value), enabled: enrichable, staleTime: 10 * 60_000, retry: false });
  const refresh = useMutation({
    mutationFn: () => api.enrich(ioc.type, ioc.value, true),
    onSuccess: (d) => {
      qc.setQueryData(["enrich", ioc.type, ioc.value], d);
      toast.ok("Enrichment refreshed.");
    },
    onError: (e) => toast.error(e, "Refresh failed"),
  });
  const data = q.data && typeof q.data === "object" && "results" in q.data && q.data.results && typeof q.data.results === "object" ? (q.data.results as Record<string, unknown>) : (q.data ?? {});
  const providers = Object.entries(data).sort(([a], [b]) => (a === "jassi" ? -1 : b === "jassi" ? 1 : a.localeCompare(b)));
  return (
    <Card>
      <div className="flex items-baseline justify-between gap-2">
        <CardTitle>Enrichment</CardTitle>
        {enrichable && (
          <Button size="sm" busy={refresh.isPending} onClick={() => refresh.mutate()}>
            Refresh
          </Button>
        )}
      </div>
      {!enrichable && <p className="m-0 text-sm text-muted">Enrichment is available for IPs, domains and URLs.</p>}
      {q.isPending && enrichable && <Loading what="look-ups" />}
      {q.isError && <ErrorBox error={q.error} onRetry={() => void q.refetch()} />}
      {q.data && providers.filter(([k]) => k !== "jassi").length === 0 && (
        <p className="m-0 text-sm text-muted">
          No enrichment sources are configured. Add VirusTotal, Shodan, Censys or AbuseIPDB under <Link to="/sources">Sources</Link>.
        </p>
      )}
      <div className="flex flex-col gap-3">
        {providers.map(([name, res]) => {
          const entry = res && typeof res === "object" && !Array.isArray(res) ? (res as Record<string, unknown>) : { data: res };
          const wrapped = "ok" in entry || "data" in entry;
          const err = typeof entry.error === "string" ? entry.error : entry.ok === false ? "Look-up failed." : null;
          const title = name === "jassi" ? "Jassi" : typeof entry.name === "string" ? entry.name : name;
          const inner = wrapped ? entry.data : entry;
          const obj = inner && typeof inner === "object" && !Array.isArray(inner) ? (inner as Record<string, unknown>) : { result: inner };
          return (
            <details key={name} open={!err} className="rounded-control bg-bg p-3">
              <summary className="cursor-pointer font-semibold">
                {title} {err ? <Badge tone="warn">unavailable</Badge> : <Badge tone="ok">ok</Badge>}
                {entry.cached === true && <span className="ml-2 text-xs font-normal text-muted">cached {relTime(String(entry.fetched_at ?? ""))}</span>}
              </summary>
              {err ? (
                <p className="m-0 mt-2 text-sm text-muted">{err}</p>
              ) : (
                <dl className="m-0 mt-2 grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-3 gap-y-1 text-sm">
                  {Object.entries(obj)
                    .filter(([k]) => k !== "error")
                    .sort(([a], [b]) => keyRank(a) - keyRank(b))
                    .slice(0, 30)
                    .map(([k, v]) => (
                      <div key={k} className="contents">
                        <dt className="text-muted">{label(k)}</dt>
                        <dd className="m-0 min-w-0">
                          <Value v={v} />
                        </dd>
                      </div>
                    ))}
                </dl>
              )}
            </details>
          );
        })}
      </div>
    </Card>
  );
}

export function IndicatorDetail() {
  const { id } = useParams();
  const iocId = Number(id);
  const qc = useQueryClient();
  const toast = useToast();
  const admin = useIsAdmin();
  const fid = useId();
  const q = useQuery({ queryKey: ["ioc", iocId], queryFn: () => api.ioc(iocId), enabled: Number.isFinite(iocId) });
  const [note, setNote] = useState<string | null>(null);
  const [allowOpen, setAllowOpen] = useState(false);
  const [reason, setReason] = useState("");
  useEffect(() => {
    if (q.data) document.title = `${q.data.value} · Jassi`;
  }, [q.data]);
  const patch = useMutation({
    mutationFn: (body: IocPatch) => api.patchIoc(iocId, body),
    onSuccess: (_d, body) => {
      toast.ok(body.status ? `Marked ${label(body.status)}. Destinations update at their next sync.` : body.note !== undefined ? "Note saved." : "Severity updated.");
      void qc.invalidateQueries({ queryKey: ["ioc", iocId] });
      void qc.invalidateQueries({ queryKey: ["iocs"] });
      setNote(null);
    },
    onError: (e) => toast.error(e, "Could not update"),
  });
  const allow = useMutation({
    mutationFn: () => api.allowlistIoc(iocId, reason.trim()),
    onSuccess: () => {
      toast.ok("Added to the allowlist. It will be removed from block lists and the SIEM.");
      setAllowOpen(false);
      setReason("");
      void qc.invalidateQueries({ queryKey: ["ioc", iocId] });
      void qc.invalidateQueries({ queryKey: ["allowlist"] });
    },
    onError: (e) => toast.error(e, "Could not allowlist"),
  });
  if (q.isPending) return <Loading what="the indicator" />;
  if (q.isError) return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  const ioc = q.data;
  const eff = ioc.severity;
  const computed = ioc.computed_severity ?? ioc.severity;
  const busy = patch.isPending;
  return (
    <>
      <nav aria-label="Breadcrumb" className="text-sm">
        <Link to="/indicators">‹ Indicators</Link>
      </nav>
      <div className="flex flex-col gap-3">
        <p className="m-0 text-sm text-muted">{TYPE_LABEL[ioc.type] ?? ioc.type}</p>
        <h1 className="page-h page-h-long font-mono break-all">{ioc.value}</h1>
        <div className="flex flex-wrap items-center gap-3">
          <SeverityBadge severity={eff} overridden={!!ioc.severity_override} />
          <ScoreBar score={ioc.score} severity={eff} />
          <StatusPill status={ioc.status} />
          <span className="text-sm text-muted">
            {ioc.source_count} source{ioc.source_count === 1 ? "" : "s"} · first seen {relTime(ioc.first_seen)} · last seen {relTime(ioc.last_seen)}
            {ioc.expires_at && ` · expires ${relTime(ioc.expires_at)}`}
          </span>
        </div>
        {ioc.categories.length > 0 && (
          <div className="flex flex-wrap gap-1">
            {ioc.categories.map((c) => (
              <Badge key={c}>{c}</Badge>
            ))}
            {ioc.tags.map((t) => (
              <Badge key={t} tone="info">
                {t}
              </Badge>
            ))}
          </div>
        )}
      </div>
      <Card>
        <CardTitle>Actions</CardTitle>
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Severity" htmlFor={`${fid}-sev`} className="w-56" help={ioc.severity_override ? `Computed from the score: ${computed}` : "Computed from the score"}>
            <Select id={`${fid}-sev`} value={ioc.severity_override ?? ""} disabled={busy} onChange={(e) => patch.mutate({ severity_override: (e.target.value || null) as IocPatch["severity_override"] })}>
              <option value="">Automatic ({computed})</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  Override: {s}
                </option>
              ))}
            </Select>
          </Field>
          {ioc.status === "active" ? (
            <>
              <ConfirmButton variant="secondary" size="md" confirmText="Mark as false positive?" busy={busy} onConfirm={() => patch.mutate({ status: "false_positive" })}>
                False positive
              </ConfirmButton>
              <ConfirmButton variant="secondary" size="md" confirmText="Revoke (stop delivering)?" busy={busy} onConfirm={() => patch.mutate({ status: "revoked" })}>
                Revoke
              </ConfirmButton>
            </>
          ) : (
            <Button busy={busy} onClick={() => patch.mutate({ status: "active" })}>
              Reactivate
            </Button>
          )}
          {ioc.status !== "allowlisted" && (
            <Button onClick={() => setAllowOpen(true)} disabled={!admin} title={admin ? undefined : "Only administrators can allowlist"}>
              Allowlist…
            </Button>
          )}
        </div>
        <div className="mt-4 flex flex-col gap-2">
          <Field label="Analyst note" htmlFor={`${fid}-note`}>
            <TextArea id={`${fid}-note`} value={note ?? ioc.note ?? ""} onChange={(e) => setNote(e.target.value)} placeholder="Why you changed this, ticket number, context…" maxLength={4000} />
          </Field>
          {note !== null && note !== (ioc.note ?? "") && (
            <div>
              <Button size="sm" variant="primary" busy={busy} onClick={() => patch.mutate({ note: note.trim() || null })}>
                Save note
              </Button>
            </div>
          )}
        </div>
      </Card>
      <div className="grid gap-4 xl:grid-cols-2">
        <Breakdown ioc={ioc} />
        <Enrichment ioc={ioc} />
      </div>
      <Card>
        <CardTitle>Sightings ({ioc.sightings.length})</CardTitle>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="text-xs text-muted">
                <th scope="col" className="border-b border-border px-2 py-1.5 text-left font-medium">Source</th>
                <th scope="col" className="border-b border-border px-2 py-1.5 text-right font-medium">Confidence</th>
                <th scope="col" className="border-b border-border px-2 py-1.5 text-left font-medium">Categories</th>
                <th scope="col" className="border-b border-border px-2 py-1.5 text-left font-medium">First seen</th>
                <th scope="col" className="border-b border-border px-2 py-1.5 text-left font-medium">Last seen</th>
                <th scope="col" className="border-b border-border px-2 py-1.5 text-left font-medium">Reference</th>
              </tr>
            </thead>
            <tbody>
              {ioc.sightings.map((s) => (
                <tr key={s.id ?? s.connector_id} className="border-b border-border last:border-b-0">
                  <td className="px-2 py-1.5">{s.connector_name ?? s.connector_kind ?? `#${s.connector_id}`}</td>
                  <td className="px-2 py-1.5 text-right tabular-nums">{s.confidence}</td>
                  <td className="px-2 py-1.5">{s.categories.join(", ") || "—"}</td>
                  <td className="px-2 py-1.5 whitespace-nowrap" title={dateTime(s.first_seen)}>{relTime(s.first_seen)}</td>
                  <td className="px-2 py-1.5 whitespace-nowrap" title={dateTime(s.last_seen)}>{relTime(s.last_seen)}</td>
                  <td className="max-w-xs truncate px-2 py-1.5">
                    {s.ref ? (
                      /^https?:\/\//.test(s.ref) ? (
                        <a href={s.ref} target="_blank" rel="noreferrer noopener">
                          {s.ref}
                        </a>
                      ) : (
                        s.ref
                      )
                    ) : (
                      "—"
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
      <Modal open={allowOpen} onClose={() => setAllowOpen(false)} title="Add to allowlist">
        <p className="m-0 text-sm text-muted">
          <span className="font-mono">{ioc.value}</span> will never be delivered again, even if feeds keep reporting it. Firewalls and the SIEM drop it at their next update.
        </p>
        <form
          className="flex flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (reason.trim().length < 3) return toast.error(new Error("Give a short reason (at least 3 characters)."));
            allow.mutate();
          }}
        >
          <Field label="Reason" htmlFor={`${fid}-reason`}>
            <TextInput id={`${fid}-reason`} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. our CDN provider, verified with vendor" maxLength={500} />
          </Field>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setAllowOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" busy={allow.isPending}>
              Allowlist
            </Button>
          </div>
        </form>
      </Modal>
    </>
  );
}
