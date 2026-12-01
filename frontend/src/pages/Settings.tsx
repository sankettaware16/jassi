/** Settings: scoring, lifecycle and retention with plain-language help; users. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState, type ReactNode } from "react";
import { api } from "../api";
import { useToast } from "../components/toast";
import { Badge, Button, Card, CardTitle, ConfirmButton, ErrorBox, Field, Loading, PageHeader, Select, Tabs, TextInput } from "../components/ui";
import { relTime } from "../lib/format";
import { useMe } from "../lib/session";
import type { Settings } from "../types";

function NumGrid({ title, help, value, keys, onChange, step = 1, min = 0, max, unit }: { title: string; help: ReactNode; value: Record<string, number>; keys: { k: string; label: string }[]; onChange: (v: Record<string, number>) => void; step?: number; min?: number; max?: number; unit?: string }) {
  const id = useId();
  return (
    <Card>
      <CardTitle>{title}</CardTitle>
      <p className="m-0 mb-3 text-sm text-muted">{help}</p>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        {keys.map(({ k, label }) => (
          <Field key={k} label={label} hint={unit} htmlFor={`${id}-${k}`}>
            <TextInput id={`${id}-${k}`} type="number" step={step} min={min} max={max} value={String(value?.[k] ?? "")} onChange={(e) => onChange({ ...value, [k]: e.target.value === "" ? 0 : Number(e.target.value) })} />
          </Field>
        ))}
      </div>
    </Card>
  );
}

const TYPES = [
  { k: "ip", label: "IP" },
  { k: "cidr", label: "IP range" },
  { k: "domain", label: "Domain" },
  { k: "url", label: "URL" },
];

function SettingsForm({ initial }: { initial: Settings }) {
  const qc = useQueryClient();
  const toast = useToast();
  const id = useId();
  const [s, setS] = useState<Settings>(initial);
  const set = <K extends keyof Settings>(k: K, v: Settings[K]) => setS((o) => ({ ...o, [k]: v }));
  const dirty = JSON.stringify(s) !== JSON.stringify(initial);
  const t = s.severity_thresholds;
  const orderOk = t.critical > t.high && t.high > t.medium && t.medium > t.low && t.low >= 0 && t.critical <= 100;
  const save = useMutation({
    mutationFn: () => api.saveSettings({
      severity_thresholds: s.severity_thresholds, reliability_weights: s.reliability_weights, half_life_days: s.half_life_days, ttl_days: s.ttl_days,
      expire_below_score: s.expire_below_score, retention_days: s.retention_days, runs_retention_days: s.runs_retention_days, darkweb_scan_hours: s.darkweb_scan_hours,
      corroboration_per_source: s.corroboration_per_source, corroboration_max: s.corroboration_max,
    }),
    onSuccess: (d) => {
      toast.ok("Settings saved. Scores are recalculated at the next maintenance run (every 30 minutes).");
      if (d && typeof d === "object") qc.setQueryData(["settings"], d);
      else void qc.invalidateQueries({ queryKey: ["settings"] });
    },
    onError: (e) => toast.error(e, "Could not save"),
  });
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (!orderOk) return toast.error(new Error("Severity thresholds must go down: critical > high > medium > low, all between 0 and 100."));
        save.mutate();
      }}
    >
      <NumGrid title="Severity thresholds" help="A score (0–100) at or above each number gets that severity. Below 'low' is 'info'. Lower numbers = more indicators blocked." value={t} keys={[{ k: "critical", label: "Critical ≥" }, { k: "high", label: "High ≥" }, { k: "medium", label: "Medium ≥" }, { k: "low", label: "Low ≥" }]} max={100} onChange={(v) => set("severity_thresholds", v as Settings["severity_thresholds"])} />
      {!orderOk && <p role="alert" className="m-0 text-sm text-danger">Thresholds must decrease from critical to low.</p>}
      <NumGrid title="Source reliability weights" help="How much a source of each reliability grade counts (0–1). A single A-grade source with full confidence reaches about 90 before bonuses." value={s.reliability_weights} keys={["A", "B", "C", "D", "E"].map((k) => ({ k, label: `Grade ${k}` }))} step={0.05} max={1} onChange={(v) => set("reliability_weights", v as Settings["reliability_weights"])} />
      <Card>
        <CardTitle>Corroboration</CardTitle>
        <p className="m-0 mb-3 text-sm text-muted">Extra points when several independent sources report the same indicator.</p>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Field label="Points per extra source" htmlFor={`${id}-cps`}>
            <TextInput id={`${id}-cps`} type="number" min={0} max={20} value={String(s.corroboration_per_source)} onChange={(e) => set("corroboration_per_source", Number(e.target.value))} />
          </Field>
          <Field label="Maximum bonus" htmlFor={`${id}-cm`}>
            <TextInput id={`${id}-cm`} type="number" min={0} max={40} value={String(s.corroboration_max)} onChange={(e) => set("corroboration_max", Number(e.target.value))} />
          </Field>
        </div>
      </Card>
      <NumGrid title="Freshness half-life" unit="days" help="Evidence from a source loses half its weight after this many days without a new sighting. IPs change hands fast, so they decay fastest." value={s.half_life_days} keys={TYPES} min={1} onChange={(v) => set("half_life_days", v as Settings["half_life_days"])} />
      <NumGrid title="Expiry (time to live)" unit="days" help="An indicator not reported by any source for this long is expired and removed from block lists and the SIEM. Firewalls see it on the 'removed' list." value={s.ttl_days} keys={TYPES} min={1} onChange={(v) => set("ttl_days", v as Settings["ttl_days"])} />
      <Card>
        <CardTitle>Lifecycle and retention</CardTitle>
        <div className="grid gap-3 md:grid-cols-4">
          <Field label="Expire below score" htmlFor={`${id}-ebs`} help="Indicators that decay below this score expire early.">
            <TextInput id={`${id}-ebs`} type="number" min={0} max={100} value={String(s.expire_below_score)} onChange={(e) => set("expire_below_score", Number(e.target.value))} />
          </Field>
          <Field label="Keep removed indicators" hint="days" htmlFor={`${id}-ret`} help="Expired, allowlisted and false-positive indicators are deleted after this.">
            <TextInput id={`${id}-ret`} type="number" min={1} value={String(s.retention_days)} onChange={(e) => set("retention_days", Number(e.target.value))} />
          </Field>
          <Field label="Keep job history" hint="days" htmlFor={`${id}-rr`} help="Runs and audit entries older than this are deleted.">
            <TextInput id={`${id}-rr`} type="number" min={1} value={String(s.runs_retention_days)} onChange={(e) => set("runs_retention_days", Number(e.target.value))} />
          </Field>
          <Field label="DarkWatch scan every" hint="hours" htmlFor={`${id}-dw`} help="How often DarkWatch checks all assets.">
            <TextInput id={`${id}-dw`} type="number" min={1} max={168} value={String(s.darkweb_scan_hours)} onChange={(e) => set("darkweb_scan_hours", Number(e.target.value))} />
          </Field>
        </div>
      </Card>
      <div className="glass sticky bottom-0 -mx-1 flex items-center gap-3 rounded-card px-1 py-3">
        <Button type="submit" variant="primary" busy={save.isPending} disabled={!dirty}>
          Save settings
        </Button>
        {dirty && (
          <Button variant="ghost" onClick={() => setS(initial)}>
            Discard changes
          </Button>
        )}
        {!dirty && <span className="text-sm text-muted">No unsaved changes.</span>}
      </div>
    </form>
  );
}

function Users() {
  const qc = useQueryClient();
  const toast = useToast();
  const me = useMe();
  const id = useId();
  const users = useQuery({ queryKey: ["users"], queryFn: api.users });
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [role, setRole] = useState<"analyst" | "admin">("analyst");
  const add = useMutation({
    mutationFn: () => api.createUser({ username: u.trim(), password: p, role }),
    onSuccess: () => {
      toast.ok(`${u.trim()} can now sign in.`);
      setU("");
      setP("");
      void qc.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (e) => toast.error(e, "Could not add the user"),
  });
  const del = useMutation({
    mutationFn: (uid: number) => api.deleteUser(uid),
    onSuccess: () => {
      toast.ok("User removed.");
      void qc.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (e) => toast.error(e, "Could not remove"),
  });
  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardTitle>Add a user</CardTitle>
        <p className="m-0 mb-3 text-sm text-muted">Analysts can view everything, triage indicators and findings. Administrators can also change sources, destinations, settings and users.</p>
        <form
          className="grid gap-3 md:grid-cols-[1fr_1fr_10rem_auto] md:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            if (u.trim().length < 3) return toast.error(new Error("Username: at least 3 characters."));
            if (p.length < 10) return toast.error(new Error("Password: at least 10 characters."));
            add.mutate();
          }}
        >
          <Field label="Username" htmlFor={`${id}-u`}>
            <TextInput id={`${id}-u`} autoComplete="off" value={u} onChange={(e) => setU(e.target.value)} maxLength={64} />
          </Field>
          <Field label="Initial password" htmlFor={`${id}-p`}>
            <TextInput id={`${id}-p`} type="password" autoComplete="new-password" value={p} onChange={(e) => setP(e.target.value)} />
          </Field>
          <Field label="Role" htmlFor={`${id}-r`}>
            <Select id={`${id}-r`} value={role} onChange={(e) => setRole(e.target.value as "analyst" | "admin")}>
              <option value="analyst">Analyst</option>
              <option value="admin">Administrator</option>
            </Select>
          </Field>
          <Button type="submit" variant="primary" busy={add.isPending}>
            Add user
          </Button>
        </form>
      </Card>
      {users.isPending && <Loading what="users" />}
      {users.isError && <ErrorBox error={users.error} onRetry={() => void users.refetch()} />}
      {users.data && (
        <Card>
          <ul className="m-0 flex list-none flex-col p-0">
            {users.data.map((x) => (
              <li key={x.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-border py-2 last:border-b-0">
                <span className="flex items-center gap-2">
                  <strong>{x.username}</strong>
                  <Badge tone={x.role === "admin" ? "info" : "neutral"}>{x.role}</Badge>
                  <span className="text-sm text-muted">last sign-in {relTime(x.last_login_at)}</span>
                </span>
                {x.username !== me.data?.username && (
                  <ConfirmButton confirmText="Remove user?" busy={del.isPending && del.variables === x.id} onConfirm={() => del.mutate(x.id)}>
                    Remove
                  </ConfirmButton>
                )}
              </li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}

export function SettingsPage() {
  const [tab, setTab] = useState<"pipeline" | "users">("pipeline");
  const q = useQuery({ queryKey: ["settings"], queryFn: api.settings });
  useEffect(() => {
    document.title = "Settings · Jassi";
  }, []);
  return (
    <>
      <PageHeader title="Settings" sub="How Jassi scores, expires and keeps indicators. Defaults suit most organisations." />
      <Tabs value={tab} onChange={setTab} tabs={[{ value: "pipeline", label: "Scoring and lifecycle" }, { value: "users", label: "Users" }]} />
      {tab === "pipeline" && (
        <>
          {q.isPending && <Loading what="settings" />}
          {q.isError && <ErrorBox error={q.error} onRetry={() => void q.refetch()} />}
          {q.data && <SettingsForm key={JSON.stringify(q.data)} initial={q.data} />}
        </>
      )}
      {tab === "users" && <Users />}
    </>
  );
}
