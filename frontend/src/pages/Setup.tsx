/** First-run setup: admin account, free API keys, SIEM, firewall feeds, done. */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { api, errorText } from "../api";
import { cleanConfig, defaultsOf, DynamicFields } from "../components/DynamicForm";
import { EdlManager, VendorHowTo } from "../components/Edl";
import { useMe, useSetupStatus } from "../lib/session";
import type { ConnectorMeta, TestResult } from "../types";

const STEPS = [
  { key: "admin", title: "Create your administrator", sub: "This account manages Jassi. You can add analysts later." },
  { key: "keys", title: "Add your free API keys", sub: "Each key unlocks another source. All are free; paste the ones you have and skip the rest — you can add them later under Sources.", optional: true },
  { key: "siem", title: "Connect your SIEM", sub: "Jassi sends scored indicators to Elasticsearch (ELK 7, 8 or 9 — free or licensed) as ECS threat.indicator documents.", optional: true },
  { key: "firewall", title: "Firewall block lists", sub: "Your firewalls pull block lists from Jassi. No firewall passwords are stored here.", optional: true },
  { key: "done", title: "Jassi is running", sub: "The first feeds are being collected now. The dashboard fills in over the next minutes." },
] as const;

type StepKey = (typeof STEPS)[number]["key"];

interface KeyCard {
  kind: string;
  also?: string[];
  title: string;
  link: string;
  linkText: string;
  what: string;
  optional?: boolean;
}

const KEY_CARDS: KeyCard[] = [
  { kind: "abuseipdb_blacklist", also: ["abuseipdb_check"], title: "AbuseIPDB", link: "https://www.abuseipdb.com/account/api", linkText: "abuseipdb.com → Account → API", what: "Top reported malicious IPs daily, plus IP reputation look-ups." },
  { kind: "otx_pulses", also: ["otx_lookup"], title: "AlienVault OTX", link: "https://otx.alienvault.com/api", linkText: "otx.alienvault.com → Settings → API key", what: "Community threat pulses with IPs, domains and URLs." },
  { kind: "virustotal", title: "VirusTotal", link: "https://www.virustotal.com/gui/my-apikey", linkText: "virustotal.com → your profile → API key", what: "Enrichment: how many antivirus engines flag an indicator (free: 4 look-ups/min)." },
  { kind: "shodan", title: "Shodan", link: "https://account.shodan.io/", linkText: "account.shodan.io → API Key", what: "Enrichment: open ports and services of an IP. Works without a key in a limited mode." },
  { kind: "censys", title: "Censys", link: "https://search.censys.io/account/api", linkText: "censys.io → Account → API / Personal access token", what: "Enrichment: hosts, certificates and services seen on the internet." },
  { kind: "threatfox", title: "abuse.ch (ThreatFox)", link: "https://auth.abuse.ch/", linkText: "auth.abuse.ch → Auth-Key", what: "Malware and C2 indicators. Optional: most abuse.ch feeds work without a key.", optional: true },
];

function Err({ text }: { text?: string | null }) {
  return text ? (
    <p role="alert" className="setup-error">
      {text}
    </p>
  ) : null;
}

function Progress({ index }: { index: number }) {
  return (
    <div className="flex flex-col gap-3">
      <div className="setup-progress" role="progressbar" aria-label="Setup progress" aria-valuemin={1} aria-valuemax={STEPS.length} aria-valuenow={index + 1} aria-valuetext={`Step ${index + 1} of ${STEPS.length}: ${STEPS[index]?.title}`}>
        <span style={{ width: `${((index + 1) / STEPS.length) * 100}%` }} />
      </div>
      <ol className="m-0 flex list-none items-center gap-1.5 p-0" aria-hidden="true">
        {STEPS.map((s, i) => (
          <li key={s.key} className="setup-dot" data-state={i < index ? "done" : i === index ? "current" : "next"} />
        ))}
      </ol>
    </div>
  );
}

function Check({ state }: { state: "done" | "working" | "failed" | "idle" }) {
  return (
    <span className="setup-check" data-state={state} aria-hidden="true">
      {state === "done" ? "✓" : state === "failed" ? "!" : ""}
    </span>
  );
}

function AdminStep({ onDone }: { onDone: () => void }) {
  const id = useId();
  const qc = useQueryClient();
  const [u, setU] = useState("admin");
  const [p, setP] = useState("");
  const [p2, setP2] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function go() {
    setErr(null);
    if (!/^[A-Za-z0-9_.@-]{3,64}$/.test(u)) return setErr("Username: 3–64 letters, digits or . _ @ -");
    if (p.length < 10) return setErr("Use a password of at least 10 characters.");
    if (p !== p2) return setErr("The two passwords are not the same.");
    setBusy(true);
    try {
      await api.setup(u, p);
      try {
        await api.login(u, p);
      } catch {
        /* the setup call may already have signed in */
      }
      qc.setQueryData(["me"], await api.me());
      onDone();
      qc.setQueryData(["setup-status"], { needs_setup: false });
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form
      className="setup-tile flex flex-col gap-5"
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy) void go();
      }}
    >
      <div>
        <label htmlFor={`${id}-u`} className="setup-label">
          Username
        </label>
        <input id={`${id}-u`} className="setup-input" autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} />
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor={`${id}-p`} className="setup-label">
            Password <span className="setup-hint">at least 10 characters</span>
          </label>
          <input id={`${id}-p`} className="setup-input" type="password" autoComplete="new-password" value={p} onChange={(e) => setP(e.target.value)} />
        </div>
        <div>
          <label htmlFor={`${id}-p2`} className="setup-label">
            Repeat password
          </label>
          <input id={`${id}-p2`} className="setup-input" type="password" autoComplete="new-password" value={p2} onChange={(e) => setP2(e.target.value)} />
        </div>
      </div>
      <Err text={err} />
      <div>
        <button type="submit" className="setup-pill" aria-disabled={busy}>
          {busy ? "Creating…" : "Create administrator"}
        </button>
      </div>
    </form>
  );
}

function KeyTile({ card, meta, configured, onSaved }: { card: KeyCard; meta: ConnectorMeta | undefined; configured: boolean; onSaved: () => void }) {
  const id = useId();
  const [key, setKey] = useState("");
  const [test, setTest] = useState<TestResult | null>(null);
  const [state, setState] = useState<"idle" | "testing" | "saving">("idle");
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(configured);
  const catalog = useQuery({ queryKey: ["connector-catalog"], queryFn: api.connectorCatalog });
  async function doTest() {
    if (!key.trim()) return setErr("Paste the key first.");
    setErr(null);
    setState("testing");
    try {
      setTest(await api.testNewConnector(card.kind, defaultsOf(meta?.fields), key.trim()));
    } catch (e) {
      setTest({ ok: false, message: errorText(e) });
    } finally {
      setState("idle");
    }
  }
  async function save() {
    if (!key.trim()) return setErr("Paste the key first.");
    setErr(null);
    setState("saving");
    try {
      for (const kind of [card.kind, ...(card.also ?? [])]) {
        const m = kind === card.kind ? meta : catalog.data?.find((c) => c.kind === kind);
        if (!m) continue;
        await api.createConnector({ kind, name: m.name, enabled: true, config: defaultsOf(m.fields), secret: key.trim(), schedule_minutes: m.default_schedule_minutes, reliability: m.default_reliability });
      }
      setSaved(true);
      setKey("");
      onSaved();
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setState("idle");
    }
  }
  if (!meta) return null;
  return (
    <div className="setup-tile flex flex-col gap-3">
      <div className="flex items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <span className="text-lg font-semibold">
            {card.title} {card.optional && <span className="setup-hint">optional</span>}
          </span>
          <span className="text-[0.9375rem] text-(--s-muted)">{card.what}</span>
        </div>
        {saved && <Check state="done" />}
      </div>
      {saved ? (
        <p className="m-0 text-[0.9375rem]">Key saved and source turned on.</p>
      ) : (
        <>
          <p className="m-0 text-sm text-(--s-muted)">
            Get it free: <a href={card.link} target="_blank" rel="noreferrer noopener">{card.linkText}</a>
          </p>
          <label htmlFor={id} className="sr-only">
            {card.title} API key
          </label>
          <input id={id} className="setup-input" type="password" autoComplete="off" spellCheck={false} placeholder="Paste your API key" value={key} onChange={(e) => { setKey(e.target.value); setTest(null); }} />
          {test && (
            <p role="status" className={test.ok ? "m-0 text-[0.9375rem] text-(--s-ok)" : "setup-error"}>
              {test.ok ? "✓ " : ""}
              {test.message || (test.ok ? "The key works." : "The key was not accepted.")}
            </p>
          )}
          <Err text={err} />
          <div className="flex flex-wrap items-center gap-4">
            <button type="button" className="setup-pill setup-pill-quiet" aria-disabled={state !== "idle"} onClick={() => state === "idle" && void doTest()}>
              {state === "testing" ? "Testing…" : "Test"}
            </button>
            <button type="button" className="setup-pill" aria-disabled={state !== "idle"} onClick={() => state === "idle" && void save()}>
              {state === "saving" ? "Saving…" : test?.ok ? "Save" : "Save anyway"}
            </button>
          </div>
        </>
      )}
    </div>
  );
}

function KeysStep({ freeFeeds, setFreeFeeds }: { freeFeeds: boolean; setFreeFeeds: (v: boolean) => void }) {
  const qc = useQueryClient();
  const catalog = useQuery({ queryKey: ["connector-catalog"], queryFn: api.connectorCatalog });
  const rows = useQuery({ queryKey: ["connectors"], queryFn: api.connectors });
  if (catalog.isPending || rows.isPending) return <p className="setup-sub">Loading sources…</p>;
  if (catalog.isError) return <Err text={errorText(catalog.error)} />;
  const kinds = new Set((rows.data ?? []).map((r) => r.kind));
  const free = catalog.data.filter((c) => c.category === "feed" && !c.requires_key && !c.deprecated && !["generic_feed", "misp"].includes(c.kind));
  return (
    <div className="flex flex-col gap-4">
      {free.filter((f) => !kinds.has(f.kind)).length === 0 ? (
        <div className="setup-tile flex flex-col gap-1">
          <span className="text-lg font-semibold">These {free.length} free feeds are already running. Add keys to get more.</span>
          <span className="text-[0.9375rem] text-(--s-muted)">{free.map((f) => f.name).join(", ")}. No key needed, so data is already flowing in.</span>
        </div>
      ) : (
        <label className="setup-tile flex cursor-pointer items-start gap-3">
          <input type="checkbox" className="mt-1 size-5 accent-accent" checked={freeFeeds} onChange={(e) => setFreeFeeds(e.target.checked)} />
          <span className="flex flex-col gap-1">
            <span className="text-lg font-semibold">Turn on the {free.filter((f) => !kinds.has(f.kind)).length} more free feeds that need no key (recommended)</span>
            <span className="text-[0.9375rem] text-(--s-muted)">
              {free.filter((f) => !kinds.has(f.kind)).map((f) => f.name).join(", ")}. {free.length - free.filter((f) => !kinds.has(f.kind)).length} other free feeds are already running.
            </span>
          </span>
        </label>
      )}
      <div className="grid gap-4 sm:grid-cols-2">
        {KEY_CARDS.map((c) => (
          <KeyTile key={c.kind} card={c} meta={catalog.data.find((m) => m.kind === c.kind)} configured={kinds.has(c.kind)} onSaved={() => void qc.invalidateQueries({ queryKey: ["connectors"] })} />
        ))}
      </div>
    </div>
  );
}

function SiemStep({ onSaved }: { onSaved: () => void }) {
  const id = useId();
  const catalog = useQuery({ queryKey: ["output-catalog"], queryFn: api.outputCatalog });
  const meta = catalog.data?.find((o) => o.kind === "elasticsearch");
  const [config, setConfig] = useState<Record<string, unknown> | null>(null);
  const [secret, setSecret] = useState("");
  const [test, setTest] = useState<TestResult | null>(null);
  const [state, setState] = useState<"idle" | "testing" | "saving" | "saved">("idle");
  const [err, setErr] = useState<string | null>(null);
  if (catalog.isPending) return <p className="setup-sub">Loading…</p>;
  if (!meta) return <Err text={catalog.isError ? errorText(catalog.error) : "The Elasticsearch output is not available in this build."} />;
  const cfg = config ?? defaultsOf(meta.fields);
  async function doTest() {
    setErr(null);
    setState("testing");
    try {
      setTest(await api.testNewOutput("elasticsearch", cleanConfig(cfg), secret || null));
    } catch (e) {
      setTest({ ok: false, message: errorText(e) });
    } finally {
      setState("idle");
    }
  }
  async function save() {
    setErr(null);
    setState("saving");
    try {
      await api.createOutput({ kind: "elasticsearch", name: "Elasticsearch", enabled: true, config: cleanConfig(cfg), secret: secret || null, min_severity: "medium", schedule_minutes: 5 });
      setState("saved");
      onSaved();
    } catch (e) {
      setErr(errorText(e));
      setState("idle");
    }
  }
  if (state === "saved") {
    return (
      <div className="setup-tile flex items-center gap-3">
        <Check state="done" />
        <p className="m-0 text-[1.0625rem]">Elasticsearch connected. Indicators of severity medium and above are sent every 5 minutes to the index shown above.</p>
      </div>
    );
  }
  return (
    <div className="setup-tile flex flex-col gap-5">
      <DynamicFields fields={meta.fields} value={cfg} onChange={setConfig} />
      {(meta.requires_secret || meta.secret_label) && (
        <div>
          <label htmlFor={`${id}-s`} className="setup-label">
            {meta.secret_label ?? "Password or API key"} <span className="setup-hint">kept encrypted</span>
          </label>
          <input id={`${id}-s`} className="setup-input" type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)} />
        </div>
      )}
      {test && (
        <p role="status" className={test.ok ? "m-0 text-[0.9375rem] text-(--s-ok)" : "setup-error"}>
          {test.ok ? "✓ Connected — " : "Could not connect — "}
          {test.message}
        </p>
      )}
      <Err text={err} />
      <div className="flex flex-wrap gap-4">
        <button type="button" className="setup-pill setup-pill-quiet" aria-disabled={state !== "idle"} onClick={() => state === "idle" && void doTest()}>
          {state === "testing" ? "Testing…" : "Test connection"}
        </button>
        <button type="button" className="setup-pill" aria-disabled={state !== "idle"} onClick={() => state === "idle" && void save()}>
          {state === "saving" ? "Saving…" : "Save destination"}
        </button>
      </div>
      <p className="m-0 text-sm text-(--s-muted)">No Elasticsearch yet? Start the bundled trial with <code>docker compose --profile elk up -d</code> and use <code>http://elasticsearch:9200</code>.</p>
    </div>
  );
}

function Tile({ children }: { children: ReactNode }) {
  return <div className="setup-tile flex flex-col gap-4">{children}</div>;
}

export function Setup() {
  const status = useSetupStatus();
  const me = useMe();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [step, setStep] = useState<StepKey>("admin");
  const [freeFeeds, setFreeFeeds] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const head = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    document.title = "Setup · Jassi";
  }, []);
  useEffect(() => {
    head.current?.focus();
  }, [step]);
  useEffect(() => {
    if (step === "admin" && status.data && !status.data.needs_setup && me.data) setStep("keys");
  }, [status.data, me.data, step]);
  if (status.isPending || me.isPending) return <div className="setup p-8 text-(--s-muted)">Loading…</div>;
  if (status.data && !status.data.needs_setup && !me.data) return <Navigate to="/login?next=%2Fsetup" replace />;
  if (me.data && me.data.role !== "admin") {
    return (
      <div className="setup">
        <div className="mx-auto flex w-full max-w-3xl flex-col gap-6 px-4 pt-16 pb-24">
          <h1 className="setup-h">Ask an administrator</h1>
          <p className="setup-sub">
            Setup changes API keys, destinations and firewall lists, so only an administrator can run it. You are signed in as {me.data.username} ({me.data.role}); ask an administrator to make these changes for you.
          </p>
          <div>
            <Link to="/" className="setup-pill">
              Back to the dashboard
            </Link>
          </div>
        </div>
      </div>
    );
  }
  const index = STEPS.findIndex((s) => s.key === step);
  const chapter = STEPS[index];
  const go = (k: StepKey) => {
    setErr(null);
    setStep(k);
  };
  async function leaveKeys() {
    if (!freeFeeds) return go("siem");
    setBusy(true);
    setErr(null);
    try {
      const [catalog, rows] = await Promise.all([api.connectorCatalog(), api.connectors()]);
      const have = new Set(rows.map((r) => r.kind));
      const todo = catalog.filter((c) => c.category === "feed" && !c.requires_key && !c.deprecated && !["generic_feed", "misp"].includes(c.kind) && !have.has(c.kind));
      const results = await Promise.allSettled(
        todo.map((m) => api.createConnector({ kind: m.kind, name: m.name, enabled: true, config: defaultsOf(m.fields), schedule_minutes: m.default_schedule_minutes, reliability: m.default_reliability })),
      );
      const failed = results.filter((r) => r.status === "rejected").length;
      await qc.invalidateQueries({ queryKey: ["connectors"] });
      if (failed) setErr(`${failed} feed(s) could not be added; you can add them under Sources.`);
      go("siem");
    } catch (e) {
      setErr(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  const next = () => {
    if (step === "keys") return void leaveKeys();
    if (step === "siem") return go("firewall");
    if (step === "firewall") return go("done");
  };
  return (
    <div className={step === "done" ? "setup cine" : "setup"}>
      <header className="mx-auto flex w-full max-w-5xl items-center justify-between px-4 py-4">
        <span className="text-sm font-semibold tracking-[0.2em]">Jassi</span>
        {me.data && step !== "done" && (
          <Link to="/" className="setup-link text-[0.9375rem]">
            Exit setup
          </Link>
        )}
      </header>
      <div className="mx-auto flex w-full max-w-3xl flex-col gap-8 px-4 pt-4 pb-24">
        {step !== "done" && <Progress index={index} />}
        <section key={step} className="setup-chapter flex flex-col gap-8" aria-labelledby="setup-chapter">
          <div className="flex flex-col gap-3">
            {step !== "done" && (
              <p className="m-0 text-sm font-semibold text-(--s-muted)">
                Step {index + 1} of {STEPS.length}
                {"optional" in chapter && chapter.optional ? " · optional" : ""}
              </p>
            )}
            <h1 id="setup-chapter" ref={head} tabIndex={-1} className="setup-h">
              {step === "done" ? <span className="setup-grad">{chapter.title}</span> : chapter.title}
            </h1>
            <p className="setup-sub">{chapter.sub}</p>
          </div>
          {step === "admin" && <AdminStep onDone={() => go("keys")} />}
          {step === "keys" && <KeysStep freeFeeds={freeFeeds} setFreeFeeds={setFreeFeeds} />}
          {step === "siem" && <SiemStep onSaved={() => void qc.invalidateQueries({ queryKey: ["outputs"] })} />}
          {step === "firewall" && (
            <>
              <Tile>
                <p className="m-0 text-[0.9375rem] text-(--s-muted)">
                  Create a token for each firewall. Jassi then shows the URLs to paste. Lists refresh by themselves and drop indicators that expire, so nothing stays blocked forever.
                </p>
                <EdlManager compact />
              </Tile>
              <Tile>
                <p className="m-0 text-lg font-semibold">Where to paste the URL</p>
                <VendorHowTo />
              </Tile>
            </>
          )}
          {step === "done" && (
            <div className="grid gap-3 sm:grid-cols-3">
              {[
                ["Collecting", "Feeds run on their schedules; the first results appear within minutes."],
                ["Scoring", "Each indicator is scored by how many reliable sources report it."],
                ["Delivering", "Destinations and firewall lists update automatically."],
              ].map(([h, t]) => (
                <div key={h} className="setup-tile flex flex-col gap-1">
                  <span className="flex items-center gap-2 text-lg font-semibold">
                    <Check state="done" /> {h}
                  </span>
                  <span className="text-[0.9375rem] text-(--s-muted)">{t}</span>
                </div>
              ))}
            </div>
          )}
          <Err text={err} />
          {step !== "admin" && (
            <div className="flex flex-wrap items-center gap-6">
              {step === "done" ? (
                <button type="button" className="setup-pill" onClick={() => navigate("/", { replace: true })}>
                  Open the dashboard
                </button>
              ) : (
                <button type="button" className="setup-pill" aria-disabled={busy} onClick={() => !busy && next()}>
                  {busy ? "Turning on feeds…" : "Continue"}
                </button>
              )}
              {step !== "done" && "optional" in chapter && chapter.optional && (
                <button type="button" className="setup-link" onClick={() => (step === "keys" ? void leaveKeys() : go(STEPS[index + 1].key))}>
                  Skip ›
                </button>
              )}
              {index > 1 && step !== "done" && (
                <button type="button" className="setup-link" onClick={() => go(STEPS[index - 1].key)}>
                  ‹ Back
                </button>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
