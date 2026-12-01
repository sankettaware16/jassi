/** Destinations: SIEM / webhook / syslog outputs and firewall block-list (EDL) tokens. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { api } from "../api";
import { cleanConfig, defaultsOf, DynamicFields, SecretField } from "../components/DynamicForm";
import { EdlManager, VendorHowTo } from "../components/Edl";
import { useToast } from "../components/toast";
import { Badge, Button, Card, CardTitle, ConfirmButton, Empty, ErrorBox, Field, Loading, Modal, Notice, PageHeader, Select, StatusDot, StatusPill, Switch, TextInput } from "../components/ui";
import { num, relTime, scheduleText } from "../lib/format";
import { useIsAdmin } from "../lib/session";
import type { KibanaSetupResult, Output, OutputMeta, Severity, TestResult } from "../types";

const MIN_SEV: { value: Severity; label: string }[] = [
  { value: "critical", label: "critical only" },
  { value: "high", label: "high and above" },
  { value: "medium", label: "medium and above" },
  { value: "low", label: "low and above" },
  { value: "info", label: "everything" },
];
const OUT_SCHEDULES = [1, 5, 15, 30, 60];

function OutputForm({ meta, initial, onClose }: { meta: OutputMeta; initial?: Output; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const id = useId();
  const [name, setName] = useState(initial?.name ?? meta.name);
  const [config, setConfig] = useState<Record<string, unknown>>({ ...defaultsOf(meta.fields), ...(initial?.config ?? {}) });
  const [secret, setSecret] = useState("");
  const [minSev, setMinSev] = useState<Severity>(initial?.min_severity ?? "medium");
  const [sched, setSched] = useState(initial?.schedule_minutes ?? 5);
  const [test, setTest] = useState<TestResult | null>(null);
  const hasMax = meta.fields.some((f) => f.name === "max_indicators");
  const body = () => ({ name: name.trim() || meta.name, config: cleanConfig(config), min_severity: minSev, schedule_minutes: sched, ...(secret ? { secret } : {}) });
  const save = useMutation({
    mutationFn: () => (initial ? api.patchOutput(initial.id, body()) : api.createOutput({ kind: meta.kind, enabled: true, ...body() })),
    onSuccess: () => {
      toast.ok(initial ? "Destination saved." : `${name} added. The first sync starts within ${sched} min.`);
      void qc.invalidateQueries({ queryKey: ["outputs"] });
      onClose();
    },
    onError: (e) => toast.error(e, "Could not save"),
  });
  const testM = useMutation({
    mutationFn: () => api.testNewOutput(meta.kind, cleanConfig(config), secret || null),
    onSuccess: setTest,
    onError: (e) => setTest({ ok: false, message: e instanceof Error ? e.message : "failed" }),
  });
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <p className="m-0 text-sm text-muted">{meta.description}</p>
      <Field label="Name" htmlFor={`${id}-n`}>
        <TextInput id={`${id}-n`} value={name} onChange={(e) => setName(e.target.value)} maxLength={128} />
      </Field>
      <DynamicFields fields={meta.fields} value={config} onChange={setConfig} />
      {(meta.requires_secret || meta.secret_label) && <SecretField label={meta.secret_label ?? "Password, token or API key"} value={secret} onChange={setSecret} hasSecret={initial?.has_secret} optional={!meta.requires_secret} />}
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label="Send indicators of" htmlFor={`${id}-sev`}>
          <Select id={`${id}-sev`} value={minSev} onChange={(e) => setMinSev(e.target.value as Severity)}>
            {MIN_SEV.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Sync" htmlFor={`${id}-sch`}>
          <Select id={`${id}-sch`} value={String(sched)} onChange={(e) => setSched(Number(e.target.value))}>
            {[...new Set([...OUT_SCHEDULES, sched])].sort((a, b) => a - b).map((m) => (
              <option key={m} value={m}>
                {scheduleText(m)}
              </option>
            ))}
          </Select>
        </Field>
        {!hasMax && (
          <Field label="Max indicators" htmlFor={`${id}-max`} hint="0 = no limit" help="Highest scores first.">
            <TextInput id={`${id}-max`} type="number" min={0} value={String(config.max_indicators ?? "")} placeholder="no limit" onChange={(e) => setConfig({ ...config, max_indicators: e.target.value === "" ? null : Number(e.target.value) })} />
          </Field>
        )}
      </div>
      {test && <Notice tone={test.ok ? "ok" : "danger"}>{test.ok ? "Connected" : "Could not connect"}: {test.message}</Notice>}
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button busy={testM.isPending} onClick={() => testM.mutate()}>
          Test connection
        </Button>
        <Button type="submit" variant="primary" busy={save.isPending}>
          {initial ? "Save" : "Add destination"}
        </Button>
      </div>
    </form>
  );
}

function OutputCard({ o, meta, admin }: { o: Output; meta: OutputMeta | undefined; admin: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [edit, setEdit] = useState(false);
  const [test, setTest] = useState<TestResult | null>(null);
  const inv = () => void qc.invalidateQueries({ queryKey: ["outputs"] });
  const act = (fn: () => Promise<unknown>, ok: string) =>
    useMutation({ mutationFn: fn, onSuccess: () => { toast.ok(ok); inv(); }, onError: (e) => toast.error(e, o.name) });
  const sync = act(() => api.syncOutput(o.id), `${o.name}: sync queued.`);
  const resync = act(() => api.resyncOutput(o.id), `${o.name}: full re-sync queued. Every qualifying indicator is pushed again.`);
  const del = act(() => api.deleteOutput(o.id), `${o.name} removed.`);
  const toggle = useMutation({
    mutationFn: (v: boolean) => api.patchOutput(o.id, { enabled: v }),
    onSuccess: (_d, v) => { toast.ok(v ? `${o.name} turned on.` : `${o.name} paused.`); inv(); },
    onError: (e) => toast.error(e, o.name),
  });
  const testM = useMutation({
    mutationFn: () => api.testOutput(o.id),
    onSuccess: (r) => setTest(r),
    onError: (e) => toast.error(e, `${o.name} test`),
  });
  const isEs = o.kind === "elasticsearch";
  const kibanaUrl = String(o.config.kibana_url ?? "").trim();
  const [kibana, setKibana] = useState<KibanaSetupResult | null>(null);
  const kibanaM = useMutation({
    mutationFn: () => api.setupKibana(o.id),
    onSuccess: (r) => {
      setKibana(r);
      if (r.ok) toast.ok(`${o.name}: Kibana data view and detection rules are ready.`);
    },
    onError: (e) => toast.error(e, `${o.name} Kibana setup`),
  });
  const max = o.config.max_indicators as number | undefined | null;
  return (
    <Card className="flex flex-col gap-3">
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1">
          <h3 className="m-0 flex items-center gap-2 text-[1.0625rem] font-semibold">
            <StatusDot status={o.last_status} enabled={o.enabled} />
            <span className="truncate">{o.name}</span>
          </h3>
          <span className="flex flex-wrap gap-2">
            <Badge>{meta?.name ?? o.kind}</Badge>
            {o.enabled ? <StatusPill status={o.last_status} /> : <Badge>paused</Badge>}
            {o.has_secret && <Badge tone="ok">credentials saved</Badge>}
          </span>
        </div>
        <Switch checked={o.enabled} label={`${o.name} enabled`} disabled={!admin || toggle.isPending} onChange={(v) => toggle.mutate(v)} />
      </div>
      <dl className="m-0 grid grid-cols-2 gap-x-3 gap-y-0.5 text-sm">
        <dt className="text-muted">Sends</dt>
        <dd className="m-0">{MIN_SEV.find((s) => s.value === o.min_severity)?.label ?? o.min_severity}</dd>
        <dt className="text-muted">Limit</dt>
        <dd className="m-0">{max ? `${num(max)} highest-scoring` : "no limit"}</dd>
        <dt className="text-muted">Sync</dt>
        <dd className="m-0">{scheduleText(o.schedule_minutes)}</dd>
        <dt className="text-muted">Last sync</dt>
        <dd className="m-0">{relTime(o.last_sync_at)}</dd>
        <dt className="text-muted">Changes last sync</dt>
        <dd className="m-0 tabular-nums">{num(o.last_count)}</dd>
      </dl>
      {o.last_status === "error" && o.last_error && <Notice tone="danger">Last error: {o.last_error}</Notice>}
      {test && <Notice tone={test.ok ? "ok" : "danger"}>{test.ok ? "Connected" : "Could not connect"}: {test.message}</Notice>}
      {kibana && (
        <Notice tone={kibana.ok ? "ok" : "danger"}>
          <span className="font-semibold">{kibana.ok ? "Kibana is set up" : "Kibana setup finished with problems"}{kibana.kibana_version ? ` (Kibana ${kibana.kibana_version})` : ""}</span>
          <ul className="m-0 mt-1 flex list-none flex-col gap-1 p-0">
            {kibana.steps.map((s) => (
              <li key={s.step}>
                <span className="font-semibold">{s.ok ? "\u2713" : "\u2717"} {s.step}:</span> {s.message}
              </li>
            ))}
          </ul>
        </Notice>
      )}
      {admin && isEs && !kibanaUrl && <p className="m-0 text-sm text-muted">Add a Kibana URL (Edit) to create the data view and Elastic Security indicator-match rules in one click.</p>}
      <div className="mt-auto flex flex-wrap items-center gap-2">
        <Button size="sm" busy={testM.isPending} onClick={() => testM.mutate()}>
          Test
        </Button>
        {admin && (
          <>
            <Button size="sm" busy={sync.isPending} disabled={!o.enabled} onClick={() => sync.mutate()}>
              Sync now
            </Button>
            <ConfirmButton variant="secondary" confirmText="Push everything again?" busy={resync.isPending} onConfirm={() => resync.mutate()}>
              Full re-sync
            </ConfirmButton>
            <Button size="sm" onClick={() => setEdit(true)}>
              Edit
            </Button>
            {isEs && (
              <Button size="sm" busy={kibanaM.isPending} disabled={!kibanaUrl} title={kibanaUrl ? `Create data view and detection rules in ${kibanaUrl}` : "Add a Kibana URL first"} onClick={() => kibanaM.mutate()}>
                Set up Kibana
              </Button>
            )}
            <span className="ml-auto">
              <ConfirmButton confirmText="Delete? (data already sent stays)" busy={del.isPending} onConfirm={() => del.mutate()}>
                Delete
              </ConfirmButton>
            </span>
          </>
        )}
      </div>
      {edit && meta && (
        <Modal open onClose={() => setEdit(false)} title={`Edit ${o.name}`} wide>
          <OutputForm meta={meta} initial={o} onClose={() => setEdit(false)} />
        </Modal>
      )}
    </Card>
  );
}

export function Destinations() {
  const admin = useIsAdmin();
  const outputs = useQuery({ queryKey: ["outputs"], queryFn: api.outputs, refetchInterval: 15_000 });
  const catalog = useQuery({ queryKey: ["output-catalog"], queryFn: api.outputCatalog, staleTime: 5 * 60_000 });
  const [adding, setAdding] = useState<OutputMeta | null>(null);
  const [picker, setPicker] = useState(false);
  useEffect(() => {
    document.title = "Destinations · Jassi";
  }, []);
  const metaOf = (o: Output) => o.meta ?? catalog.data?.find((m) => m.kind === o.kind);
  return (
    <>
      <PageHeader
        title="Destinations"
        sub="Where scored indicators go. Jassi sends only what changed since the last sync and removes indicators that expire or are allowlisted."
        actions={
          admin && (
            <Button variant="primary" disabled={!catalog.data} onClick={() => setPicker(true)}>
              Add destination
            </Button>
          )
        }
      />
      <section className="flex flex-col gap-3" aria-labelledby="out-h">
        <h2 id="out-h" className="section-h">
          SIEM and integrations
        </h2>
        {outputs.isPending && <Loading what="destinations" />}
        {outputs.isError && <ErrorBox error={outputs.error} onRetry={() => void outputs.refetch()} />}
        {outputs.data && outputs.data.length === 0 && (
          <Empty title="Nothing is delivered yet" action={admin && catalog.data && <Button variant="primary" onClick={() => setPicker(true)}>Connect Elasticsearch</Button>}>
            Connect Elasticsearch (any 7.x/8.x/9.x, free or licensed) to use indicators in Kibana and Elastic Security indicator-match rules, or send them to a webhook or syslog.
          </Empty>
        )}
        {outputs.data && outputs.data.length > 0 && (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {outputs.data.map((o) => (
              <OutputCard key={o.id} o={o} meta={metaOf(o)} admin={admin} />
            ))}
          </div>
        )}
      </section>
      <section className="flex flex-col gap-3" aria-labelledby="edl-h">
        <div>
          <h2 id="edl-h" className="section-h">
            Firewall block lists (EDL)
          </h2>
          <p className="m-0 text-sm text-muted">Firewalls pull plain-text lists from Jassi on their own schedule. Each token gives URLs per type and minimum severity, plus "removed" lists to automate unblocking.</p>
        </div>
        <Card>{admin ? <EdlManager /> : <p className="m-0 text-sm text-muted">Only administrators can create block-list tokens.</p>}</Card>
        <Card>
          <CardTitle>How to add the list to your firewall</CardTitle>
          <VendorHowTo />
        </Card>
      </section>
      <Modal open={picker} onClose={() => setPicker(false)} title="Add a destination">
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {(catalog.data ?? []).map((m) => (
            <li key={m.kind}>
              <button
                type="button"
                className="flex w-full cursor-pointer flex-col gap-1 rounded-control border-2 border-transparent bg-surface p-3 text-left text-text hover:border-border"
                onClick={() => {
                  setPicker(false);
                  setAdding(m);
                }}
              >
                <span className="font-semibold">{m.name}</span>
                <span className="text-sm text-muted">{m.description}</span>
              </button>
            </li>
          ))}
        </ul>
      </Modal>
      {adding && (
        <Modal open onClose={() => setAdding(null)} title={`Add ${adding.name}`} wide>
          <OutputForm meta={adding} onClose={() => setAdding(null)} />
        </Modal>
      )}
    </>
  );
}
