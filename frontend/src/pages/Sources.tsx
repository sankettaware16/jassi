/** Sources: configured connectors grouped by category, with key, schedule, reliability, test/run. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useMemo, useState } from "react";
import { api } from "../api";
import { cleanConfig, defaultsOf, DynamicFields, SecretField } from "../components/DynamicForm";
import { useToast } from "../components/toast";
import { Badge, Button, Card, ConfirmButton, Empty, ErrorBox, Field, Loading, Modal, Notice, PageHeader, Select, StatusDot, StatusPill, Switch, TextInput } from "../components/ui";
import { num, RELIABILITY, relTime, scheduleText, SCHEDULES } from "../lib/format";
import { useIsAdmin } from "../lib/session";
import type { Connector, ConnectorMeta, Reliability, TestResult } from "../types";

const GROUPS: { key: ConnectorMeta["category"]; title: string; sub: string }[] = [
  { key: "feed", title: "Feeds", sub: "Lists of malicious indicators pulled on a schedule." },
  { key: "enrichment", title: "Enrichment", sub: "Look-up services used on an indicator's page. They do not add indicators." },
  { key: "darkweb", title: "DarkWatch sources", sub: "Dark-web, leak and look-alike monitoring of your assets." },
];

function EditDialog({ c, meta, onClose }: { c: Connector; meta: ConnectorMeta | undefined; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const id = useId();
  const [name, setName] = useState(c.name);
  const [config, setConfig] = useState<Record<string, unknown>>({ ...defaultsOf(meta?.fields), ...c.config });
  const [secret, setSecret] = useState("");
  const save = useMutation({
    mutationFn: () => api.patchConnector(c.id, { name: name.trim() || c.name, config: cleanConfig(config), ...(secret ? { secret } : {}) }),
    onSuccess: () => {
      toast.ok("Source saved.");
      void qc.invalidateQueries({ queryKey: ["connectors"] });
      onClose();
    },
    onError: (e) => toast.error(e, "Could not save"),
  });
  const needsKey = meta ? meta.requires_key || meta.key_optional : c.has_secret;
  return (
    <Modal open onClose={onClose} title={`Edit ${c.name}`} wide>
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <Field label="Name" htmlFor={`${id}-n`}>
          <TextInput id={`${id}-n`} value={name} onChange={(e) => setName(e.target.value)} maxLength={128} />
        </Field>
        {needsKey && <SecretField label="API key" value={secret} onChange={setSecret} hasSecret={c.has_secret} optional={meta?.key_optional} help={meta?.key_help ?? undefined} />}
        {meta && <DynamicFields fields={meta.fields} value={config} onChange={setConfig} />}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" busy={save.isPending}>
            Save
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function SourceCard({ c, meta, admin }: { c: Connector; meta: ConnectorMeta | undefined; admin: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const id = useId();
  const [edit, setEdit] = useState(false);
  const [test, setTest] = useState<TestResult | null>(null);
  const inv = () => void qc.invalidateQueries({ queryKey: ["connectors"] });
  const patch = useMutation({
    mutationFn: (body: Parameters<typeof api.patchConnector>[1]) => api.patchConnector(c.id, body),
    onSuccess: (_d, body) => {
      toast.ok(body.enabled !== undefined ? (body.enabled ? `${c.name} turned on.` : `${c.name} turned off.`) : `${c.name} updated.`);
      inv();
    },
    onError: (e) => toast.error(e, "Could not update"),
  });
  const testM = useMutation({
    mutationFn: () => api.testConnector(c.id),
    onSuccess: (r) => {
      setTest(r);
      if (r.ok) toast.ok(`${c.name}: ${r.message || "works"}`);
      else toast.error(new Error(r.message || "test failed"), c.name);
    },
    onError: (e) => toast.error(e, `${c.name} test`),
  });
  const run = useMutation({
    mutationFn: () => api.runConnector(c.id),
    onSuccess: () => {
      toast.ok(`${c.name} queued. The worker starts it within 30 seconds.`);
      inv();
    },
    onError: (e) => toast.error(e, "Could not queue"),
  });
  const del = useMutation({
    mutationFn: () => api.deleteConnector(c.id),
    onSuccess: () => {
      toast.ok(`${c.name} removed. Its sightings are removed and scores recalculated.`);
      inv();
    },
    onError: (e) => toast.error(e, "Could not delete"),
  });
  const rel = RELIABILITY.find((r) => r.value === c.reliability);
  const missingKey = meta?.requires_key && !c.has_secret;
  const isFeed = (meta?.category ?? "feed") === "feed";
  return (
    <Card className="flex flex-col gap-3">
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1">
          <h3 className="m-0 flex items-center gap-2 text-[1.0625rem] font-semibold">
            <StatusDot status={c.last_status} enabled={c.enabled} />
            <span className="truncate">{c.name}</span>
          </h3>
          {meta?.description && <p className="m-0 text-sm text-muted">{meta.description}</p>}
        </div>
        <Switch checked={c.enabled} label={`${c.name} enabled`} disabled={!admin || patch.isPending} onChange={(v) => patch.mutate({ enabled: v })} />
      </div>
      <div className="flex flex-wrap items-center gap-2 text-sm">
        {c.enabled ? <StatusPill status={c.last_status} text={meta?.category === "enrichment" && c.last_status === "never" ? "on demand" : undefined} /> : <Badge>off</Badge>}
        {c.has_secret ? <Badge tone="ok">key saved</Badge> : meta?.requires_key ? <Badge tone="warn">key needed</Badge> : meta?.key_optional ? <Badge>no key (optional)</Badge> : null}
        {meta?.ioc_types?.map((t) => (
          <Badge key={t}>{t}</Badge>
        ))}
      </div>
      <dl className="m-0 grid grid-cols-2 gap-x-3 gap-y-0.5 text-sm">
        <dt className="text-muted">Last run</dt>
        <dd className="m-0">{relTime(c.last_run_at)}</dd>
        <dt className="text-muted">Last success</dt>
        <dd className="m-0">{relTime(c.last_success_at)}</dd>
        {isFeed && (
          <>
            <dt className="text-muted">Items last run</dt>
            <dd className="m-0 tabular-nums">{num(c.last_count)}</dd>
          </>
        )}
        {c.ioc_count !== undefined && (
          <>
            <dt className="text-muted">Active indicators</dt>
            <dd className="m-0 tabular-nums">{num(c.ioc_count)}</dd>
          </>
        )}
      </dl>
      {missingKey && <Notice tone="warn">This source needs an API key. Click "Edit" and paste it. {meta?.homepage && <a href={meta.homepage} target="_blank" rel="noreferrer noopener">Get a free key</a>}</Notice>}
      {c.last_status === "error" && c.last_error && <Notice tone="danger">Last error: {c.last_error}</Notice>}
      {test && <Notice tone={test.ok ? "ok" : "danger"}>{test.ok ? "Test passed" : "Test failed"}: {test.message}</Notice>}
      {isFeed && (
        <div className="grid gap-2 sm:grid-cols-2">
          <Field label="Reliability" htmlFor={`${id}-r`} help={rel?.help}>
            <Select id={`${id}-r`} value={c.reliability} disabled={!admin} onChange={(e) => patch.mutate({ reliability: e.target.value as Reliability })}>
              {RELIABILITY.map((r) => (
                <option key={r.value} value={r.value}>
                  {r.label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Schedule" htmlFor={`${id}-s`}>
            <Select id={`${id}-s`} value={String(c.schedule_minutes)} disabled={!admin} onChange={(e) => patch.mutate({ schedule_minutes: Number(e.target.value) })}>
              {[...new Set([...SCHEDULES, c.schedule_minutes])].sort((a, b) => a - b).map((m) => (
                <option key={m} value={m}>
                  {scheduleText(m)}
                </option>
              ))}
            </Select>
          </Field>
        </div>
      )}
      <div className="mt-auto flex flex-wrap items-center gap-2 pt-1">
        <Button size="sm" busy={testM.isPending} onClick={() => testM.mutate()}>
          Test
        </Button>
        {(meta?.category ?? "feed") !== "enrichment" && (
          <Button size="sm" busy={run.isPending} disabled={!c.enabled || !admin} onClick={() => run.mutate()} title={c.enabled ? undefined : "Turn the source on first"}>
            Run now
          </Button>
        )}
        {admin && (
          <Button size="sm" onClick={() => setEdit(true)}>
            Edit{meta?.requires_key || meta?.key_optional ? " / key" : ""}
          </Button>
        )}
        {meta?.homepage && (
          <a href={meta.homepage} target="_blank" rel="noreferrer noopener" className="text-sm">
            Website
          </a>
        )}
        <span className="ml-auto">
          {admin && (
            <ConfirmButton confirmText="Delete this source?" busy={del.isPending} onConfirm={() => del.mutate()}>
              Delete
            </ConfirmButton>
          )}
        </span>
      </div>
      {edit && <EditDialog c={c} meta={meta} onClose={() => setEdit(false)} />}
    </Card>
  );
}

function AddDialog({ open, onClose, catalog, configured }: { open: boolean; onClose: () => void; catalog: ConnectorMeta[]; configured: Set<string> }) {
  const qc = useQueryClient();
  const toast = useToast();
  const id = useId();
  const [pick, setPick] = useState<ConnectorMeta | null>(null);
  const [name, setName] = useState("");
  const [config, setConfig] = useState<Record<string, unknown>>({});
  const [secret, setSecret] = useState("");
  const [test, setTest] = useState<TestResult | null>(null);
  const [filter, setFilter] = useState("");
  const choose = (m: ConnectorMeta) => {
    setPick(m);
    setName(m.name);
    setConfig(defaultsOf(m.fields));
    setSecret("");
    setTest(null);
  };
  const close = () => {
    setPick(null);
    onClose();
  };
  const testM = useMutation({
    mutationFn: () => api.testNewConnector(pick!.kind, cleanConfig(config), secret || null),
    onSuccess: setTest,
    onError: (e) => setTest({ ok: false, message: e instanceof Error ? e.message : "failed" }),
  });
  const create = useMutation({
    mutationFn: () => api.createConnector({ kind: pick!.kind, name: name.trim() || pick!.name, enabled: true, config: cleanConfig(config), secret: secret || null, schedule_minutes: pick!.default_schedule_minutes, reliability: pick!.default_reliability }),
    onSuccess: () => {
      toast.ok(`${name || pick!.name} added and turned on.`);
      void qc.invalidateQueries({ queryKey: ["connectors"] });
      close();
    },
    onError: (e) => toast.error(e, "Could not add the source"),
  });
  const multi = new Set(["generic_feed", "misp"]);
  const available = catalog.filter((m) => multi.has(m.kind) || !configured.has(m.kind)).filter((m) => !filter || `${m.name} ${m.description}`.toLowerCase().includes(filter.toLowerCase()));
  return (
    <Modal open={open} onClose={close} title={pick ? `Add ${pick.name}` : "Add a source"} wide>
      {!pick ? (
        <div className="flex flex-col gap-3">
          <TextInput type="search" aria-label="Filter sources" placeholder="Filter…" value={filter} onChange={(e) => setFilter(e.target.value)} />
          {available.length === 0 && <p className="m-0 text-sm text-muted">Every built-in source is already added. Use "Generic feed" for any other list.</p>}
          <ul className="m-0 grid max-h-[60vh] list-none gap-2 overflow-y-auto p-0 sm:grid-cols-2">
            {available.map((m) => (
              <li key={m.kind}>
                <button type="button" className="flex h-full w-full cursor-pointer flex-col gap-1 rounded-control border-2 border-transparent bg-surface p-3 text-left text-text hover:border-border" onClick={() => choose(m)}>
                  <span className="flex flex-wrap items-center gap-2 font-semibold">
                    {m.name}
                    <Badge>{m.category}</Badge>
                    {m.requires_key ? <Badge tone="warn">free key</Badge> : <Badge tone="ok">no key</Badge>}
                  </span>
                  <span className="text-sm text-muted">{m.description}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (pick.requires_key && !secret) return toast.error(new Error("This source needs an API key."));
            create.mutate();
          }}
        >
          <p className="m-0 text-sm text-muted">
            {pick.description} {pick.homepage && <a href={pick.homepage} target="_blank" rel="noreferrer noopener">Website</a>}
          </p>
          <Field label="Name" htmlFor={`${id}-n`}>
            <TextInput id={`${id}-n`} value={name} onChange={(e) => setName(e.target.value)} maxLength={128} />
          </Field>
          {(pick.requires_key || pick.key_optional) && <SecretField label="API key" value={secret} onChange={setSecret} optional={pick.key_optional} help={pick.key_help ?? undefined} />}
          <DynamicFields fields={pick.fields} value={config} onChange={setConfig} />
          {test && <Notice tone={test.ok ? "ok" : "danger"}>{test.ok ? "Test passed" : "Test failed"}: {test.message}</Notice>}
          <div className="flex flex-wrap justify-between gap-2">
            <Button variant="ghost" onClick={() => setPick(null)}>
              ‹ All sources
            </Button>
            <span className="flex gap-2">
              <Button busy={testM.isPending} onClick={() => testM.mutate()}>
                Test
              </Button>
              <Button type="submit" variant="primary" busy={create.isPending}>
                Add source
              </Button>
            </span>
          </div>
        </form>
      )}
    </Modal>
  );
}

export function Sources() {
  const admin = useIsAdmin();
  const rows = useQuery({ queryKey: ["connectors"], queryFn: api.connectors, refetchInterval: 15_000 });
  const catalog = useQuery({ queryKey: ["connector-catalog"], queryFn: api.connectorCatalog, staleTime: 5 * 60_000 });
  const [adding, setAdding] = useState(false);
  useEffect(() => {
    document.title = "Sources · Jassi";
  }, []);
  const metaOf = useMemo(() => {
    const m = new Map((catalog.data ?? []).map((c) => [c.kind, c]));
    return (c: Connector) => c.meta ?? m.get(c.kind);
  }, [catalog.data]);
  if (rows.isPending) return <Loading what="sources" />;
  if (rows.isError) return <ErrorBox error={rows.error} onRetry={() => void rows.refetch()} />;
  const configured = new Set(rows.data.map((r) => r.kind));
  return (
    <>
      <PageHeader
        title="Sources"
        sub="Where Jassi gets threat intelligence. Reliability sets how much each source counts in the score."
        actions={
          admin && (
            <Button variant="primary" onClick={() => setAdding(true)} disabled={!catalog.data}>
              Add source
            </Button>
          )
        }
      />
      {rows.data.length === 0 && (
        <Empty title="No sources yet" action={admin && <Button variant="primary" onClick={() => setAdding(true)}>Add your first source</Button>}>
          Start with the free feeds that need no key (abuse.ch, Spamhaus, Tor exits…), then add your AbuseIPDB and OTX keys for more coverage.
        </Empty>
      )}
      {GROUPS.map((g) => {
        const list = rows.data.filter((c) => (metaOf(c)?.category ?? "feed") === g.key);
        if (!list.length) return null;
        return (
          <section key={g.key} className="flex flex-col gap-3" aria-labelledby={`grp-${g.key}`}>
            <div>
              <h2 id={`grp-${g.key}`} className="section-h">
                {g.title} <span className="text-base font-normal text-muted">({list.length})</span>
              </h2>
              <p className="m-0 text-sm text-muted">{g.sub}</p>
            </div>
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {list.map((c) => (
                <SourceCard key={c.id} c={c} meta={metaOf(c)} admin={admin} />
              ))}
            </div>
          </section>
        );
      })}
      {catalog.data && <AddDialog open={adding} onClose={() => setAdding(false)} catalog={catalog.data} configured={configured} />}
    </>
  );
}
