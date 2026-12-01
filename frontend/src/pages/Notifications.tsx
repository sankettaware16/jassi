/** Notification channels: Slack, Teams, webhook, email — with events and a test button. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { api } from "../api";
import { cleanConfig, defaultsOf, DynamicFields, SecretField } from "../components/DynamicForm";
import { useToast } from "../components/toast";
import { Badge, Button, Card, Check, ConfirmButton, Empty, ErrorBox, Field, Loading, Modal, Notice, PageHeader, Select, Switch, TextInput } from "../components/ui";
import { relTime } from "../lib/format";
import { useIsAdmin } from "../lib/session";
import type { NotifyChannel, NotifyMeta, Severity, TestResult } from "../types";

const EVENTS: { value: string; label: string; help: string }[] = [
  { value: "darkweb.finding", label: "DarkWatch finding", help: "Something about your assets appeared on a dark-web or leak source." },
  { value: "ti.critical", label: "New critical indicator", help: "A new indicator reached critical severity." },
  { value: "connector.error", label: "Source failing", help: "A threat-intel source started failing." },
  { value: "output.error", label: "Destination failing", help: "Delivery to the SIEM or a webhook started failing." },
];

function ChannelForm({ meta, initial, onClose }: { meta: NotifyMeta; initial?: NotifyChannel; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const id = useId();
  const [name, setName] = useState(initial?.name ?? meta.name);
  const [config, setConfig] = useState<Record<string, unknown>>({ ...defaultsOf(meta.fields), ...(initial?.config ?? {}) });
  const [secret, setSecret] = useState("");
  const [minSev, setMinSev] = useState<Severity>(initial?.min_severity ?? "high");
  const [events, setEvents] = useState<string[]>(initial?.events ?? ["darkweb.finding", "ti.critical", "connector.error"]);
  const eventList = meta.events?.length ? EVENTS.filter((e) => meta.events!.includes(e.value)).concat(meta.events.filter((v) => !EVENTS.some((e) => e.value === v)).map((v) => ({ value: v, label: v, help: "" }))) : EVENTS;
  const save = useMutation({
    mutationFn: () => {
      const body = { name: name.trim() || meta.name, config: cleanConfig(config), min_severity: minSev, events, ...(secret ? { secret } : {}) };
      return initial ? api.patchChannel(initial.id, body) : api.createChannel({ kind: meta.kind, enabled: true, ...body });
    },
    onSuccess: () => {
      toast.ok(initial ? "Channel saved." : `${name} added. Use "Send test" to check it.`);
      void qc.invalidateQueries({ queryKey: ["channels"] });
      onClose();
    },
    onError: (e) => toast.error(e, "Could not save"),
  });
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (!events.length) return toast.error(new Error("Pick at least one event."));
        if (!initial && (meta.secret_required ?? meta.requires_secret) && !secret) return toast.error(new Error(`${meta.secret_label ?? "Secret"} is required.`));
        save.mutate();
      }}
    >
      {(meta.description || meta.help) && <p className="m-0 text-sm text-muted">{meta.description ?? meta.help}</p>}
      <Field label="Name" htmlFor={`${id}-n`}>
        <TextInput id={`${id}-n`} value={name} onChange={(e) => setName(e.target.value)} maxLength={128} />
      </Field>
      <DynamicFields fields={meta.fields} value={config} onChange={setConfig} />
      {(meta.secret_label || meta.requires_secret) && <SecretField label={meta.secret_label ?? "Secret"} value={secret} onChange={setSecret} hasSecret={initial?.has_secret} optional={!(meta.secret_required ?? meta.requires_secret)} />}
      <Field label="Minimum severity" htmlFor={`${id}-s`} help="Findings and indicators below this are not sent.">
        <Select id={`${id}-s`} value={minSev} onChange={(e) => setMinSev(e.target.value as Severity)}>
          <option value="critical">critical only</option>
          <option value="high">high and above</option>
          <option value="medium">medium and above</option>
          <option value="low">low and above</option>
          <option value="info">everything</option>
        </Select>
      </Field>
      <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
        <legend className="mb-1 text-sm font-medium">Send me</legend>
        {eventList.map((ev) => (
          <div key={ev.value} className="flex flex-col">
            <Check checked={events.includes(ev.value)} onChange={(e) => setEvents(e.target.checked ? [...events, ev.value] : events.filter((x) => x !== ev.value))}>
              {ev.label}
            </Check>
            {ev.help && <span className="pl-6 text-xs text-muted">{ev.help}</span>}
          </div>
        ))}
      </fieldset>
      <div className="flex justify-end gap-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="primary" busy={save.isPending}>
          {initial ? "Save" : "Add channel"}
        </Button>
      </div>
    </form>
  );
}

function ChannelCard({ c, meta, admin }: { c: NotifyChannel; meta: NotifyMeta | undefined; admin: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [edit, setEdit] = useState(false);
  const [test, setTest] = useState<TestResult | null>(null);
  const inv = () => void qc.invalidateQueries({ queryKey: ["channels"] });
  const toggle = useMutation({
    mutationFn: (v: boolean) => api.patchChannel(c.id, { enabled: v }),
    onSuccess: (_d, v) => { toast.ok(v ? `${c.name} turned on.` : `${c.name} muted.`); inv(); },
    onError: (e) => toast.error(e, c.name),
  });
  const testM = useMutation({
    mutationFn: () => api.testChannel(c.id),
    onSuccess: (r) => { setTest(r); if (r.ok) toast.ok(`Test message sent to ${c.name}.`); },
    onError: (e) => toast.error(e, `${c.name} test`),
  });
  const del = useMutation({
    mutationFn: () => api.deleteChannel(c.id),
    onSuccess: () => { toast.ok(`${c.name} removed.`); inv(); },
    onError: (e) => toast.error(e, c.name),
  });
  return (
    <Card className="flex flex-col gap-3">
      <div className="flex items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h3 className="m-0 text-[1.0625rem] font-semibold">{c.name}</h3>
          <span className="flex flex-wrap gap-1.5">
            <Badge>{meta?.name ?? c.kind}</Badge>
            <Badge tone="info">{c.min_severity}+</Badge>
            {c.has_secret && <Badge tone="ok">secret saved</Badge>}
          </span>
        </div>
        <Switch checked={c.enabled} label={`${c.name} enabled`} disabled={!admin || toggle.isPending} onChange={(v) => toggle.mutate(v)} />
      </div>
      <p className="m-0 text-sm text-muted">Sends: {c.events.map((e) => EVENTS.find((x) => x.value === e)?.label ?? e).join(", ") || "nothing"}</p>
      <p className="m-0 text-xs text-muted">added {relTime(c.created_at)}</p>
      {test && <Notice tone={test.ok ? "ok" : "danger"}>{test.ok ? "Delivered" : "Failed"}: {test.message}</Notice>}
      <div className="mt-auto flex flex-wrap items-center gap-2">
        <Button size="sm" busy={testM.isPending} onClick={() => testM.mutate()}>
          Send test
        </Button>
        {admin && meta && (
          <Button size="sm" onClick={() => setEdit(true)}>
            Edit
          </Button>
        )}
        {admin && (
          <span className="ml-auto">
            <ConfirmButton confirmText="Delete channel?" busy={del.isPending} onConfirm={() => del.mutate()}>
              Delete
            </ConfirmButton>
          </span>
        )}
      </div>
      {edit && meta && (
        <Modal open onClose={() => setEdit(false)} title={`Edit ${c.name}`} wide>
          <ChannelForm meta={meta} initial={c} onClose={() => setEdit(false)} />
        </Modal>
      )}
    </Card>
  );
}

export function Notifications() {
  const admin = useIsAdmin();
  const channels = useQuery({ queryKey: ["channels"], queryFn: api.channels });
  const catalog = useQuery({ queryKey: ["notify-catalog"], queryFn: api.notifyCatalog, staleTime: 5 * 60_000 });
  const [picker, setPicker] = useState(false);
  const [adding, setAdding] = useState<NotifyMeta | null>(null);
  useEffect(() => {
    document.title = "Notifications · Jassi";
  }, []);
  const metaOf = (c: NotifyChannel) => c.meta ?? catalog.data?.find((m) => m.kind === c.kind);
  return (
    <>
      <PageHeader title="Notifications" sub="Where Jassi tells people about DarkWatch findings, new critical indicators and failing sources." actions={admin && <Button variant="primary" disabled={!catalog.data} onClick={() => setPicker(true)}>Add channel</Button>} />
      {channels.isPending && <Loading what="channels" />}
      {channels.isError && <ErrorBox error={channels.error} onRetry={() => void channels.refetch()} />}
      {channels.data && channels.data.length === 0 && (
        <Empty title="No channels yet" action={admin && catalog.data && <Button variant="primary" onClick={() => setPicker(true)}>Add Slack, Teams, email or webhook</Button>}>
          Without a channel, findings are only visible here in Jassi. Add at least one so the right people hear about a leak quickly.
        </Empty>
      )}
      {channels.data && channels.data.length > 0 && (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {channels.data.map((c) => (
            <ChannelCard key={c.id} c={c} meta={metaOf(c)} admin={admin} />
          ))}
        </div>
      )}
      <Modal open={picker} onClose={() => setPicker(false)} title="Add a channel">
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {(catalog.data ?? []).map((m) => (
            <li key={m.kind}>
              <button type="button" className="flex w-full cursor-pointer flex-col gap-1 rounded-control border-2 border-transparent bg-surface p-3 text-left text-text hover:border-border" onClick={() => { setPicker(false); setAdding(m); }}>
                <span className="font-semibold">{m.name}</span>
                {(m.description || m.help) && <span className="text-sm text-muted">{m.description ?? m.help}</span>}
              </button>
            </li>
          ))}
        </ul>
      </Modal>
      {adding && (
        <Modal open onClose={() => setAdding(null)} title={`Add ${adding.name}`} wide>
          <ChannelForm meta={adding} onClose={() => setAdding(null)} />
        </Modal>
      )}
    </>
  );
}
