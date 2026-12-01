/** Firewall block lists (EDL): tokens, generated URLs per type and severity, vendor how-tos. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";
import { api } from "../api";
import { relTime } from "../lib/format";
import type { EdlToken } from "../types";
import { useToast } from "./toast";
import { Badge, Button, ConfirmButton, CopyField, Empty, ErrorBox, Field, Loading, Select, TextInput } from "./ui";

const TYPES: { t: string; label: string }[] = [
  { t: "ip", label: "IP addresses" },
  { t: "cidr", label: "IP ranges (CIDR)" },
  { t: "domain", label: "Domains" },
  { t: "url", label: "URLs" },
];

export function edlUrl(token: string, type: string, minSeverity: string, removed = false): string {
  const base = window.location.origin;
  return removed ? `${base}/edl/${token}/removed/${type}.txt?since_hours=24` : `${base}/edl/${token}/${type}.txt?min_severity=${minSeverity}`;
}

export const VENDORS: { name: string; steps: string[] }[] = [
  {
    name: "Palo Alto Networks (PAN-OS)",
    steps: [
      "Objects → External Dynamic Lists → Add.",
      "Type: IP List (for IPs and ranges), Domain List, or URL List. Source: paste the URL.",
      "Repeat: Every five minutes or Hourly. Check 'Test Source URL'.",
      "Use the list in a Security policy rule (source/destination address = the EDL) with action Deny/Drop, then Commit.",
    ],
  },
  {
    name: "Fortinet FortiGate",
    steps: [
      "Security Fabric → External Connectors → Create New → Threat Feeds → IP Address (or Domain Name / FortiGuard Category for URLs).",
      "URI of external resource: paste the URL. Refresh rate: 5–60 minutes.",
      "Use the IP connector as source/destination in a firewall policy with action DENY; use the domain feed in a DNS filter profile.",
    ],
  },
  {
    name: "pfSense / OPNsense",
    steps: [
      "Firewall → Aliases → Add. Type: URL Table (IPs) (pfSense) or URL Table (OPNsense).",
      "Paste the URL, refresh frequency 1 day or less (OPNsense allows hours).",
      "Create a block rule on WAN/LAN with the alias as source or destination. pfBlockerNG can also import the URL as a custom feed.",
    ],
  },
  {
    name: "Check Point",
    steps: [
      "Use Custom Intelligence Feeds (R81+): Threat Prevention → Custom Intelligence → New feed, format: flat list, URL: paste the URL.",
      "Or create a Network Feed object (R81.10+): Objects → New → Network Feed, URL, interval 5–60 minutes, and use it in an Access Control rule with action Drop.",
    ],
  },
];

export function VendorHowTo() {
  return (
    <div className="grid gap-3 md:grid-cols-2">
      {VENDORS.map((v) => (
        <details key={v.name} className="rounded-control bg-bg p-4">
          <summary className="cursor-pointer font-semibold">{v.name}</summary>
          <ol className="mt-2 mb-0 flex flex-col gap-1 pl-5 text-sm text-muted">
            {v.steps.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ol>
        </details>
      ))}
    </div>
  );
}

export function EdlUrls({ token, minSeverity }: { token: string; minSeverity: string }) {
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col gap-2">
        <p className="m-0 text-sm font-semibold">Block lists (severity {minSeverity} and above)</p>
        {TYPES.map(({ t, label }) => (
          <div key={t} className="grid items-center gap-1 sm:grid-cols-[9rem_1fr]">
            <span className="text-sm text-muted">{label}</span>
            <CopyField value={edlUrl(token, t, minSeverity)} label={`${label} block list URL`} />
          </div>
        ))}
      </div>
      <div className="flex flex-col gap-2">
        <p className="m-0 text-sm font-semibold">Removed in the last 24 h (for unblock automation)</p>
        {TYPES.slice(0, 3).map(({ t, label }) => (
          <div key={t} className="grid items-center gap-1 sm:grid-cols-[9rem_1fr]">
            <span className="text-sm text-muted">{label}</span>
            <CopyField value={edlUrl(token, t, minSeverity, true)} label={`${label} removed list URL`} />
          </div>
        ))}
      </div>
      <p className="m-0 text-xs text-muted">
        Add <code>&amp;limit=N</code> to stay within your firewall's list size (highest scores first). Firewalls that pull these lists see indicators disappear automatically when they expire or are allowlisted.
      </p>
    </div>
  );
}

/** Token management: create (token shown once), list, revoke. */
export function EdlManager({ compact = false }: { compact?: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const id = useId();
  const tokens = useQuery({ queryKey: ["edl-tokens"], queryFn: api.edlTokens });
  const [name, setName] = useState("Firewall");
  const [sev, setSev] = useState("high");
  const [created, setCreated] = useState<EdlToken | null>(null);
  const create = useMutation({
    mutationFn: () => api.createEdlToken(name.trim() || "Firewall"),
    onSuccess: (t) => {
      setCreated(t);
      toast.ok("Block-list token created. Copy the URLs now: the token is shown only once.");
      void qc.invalidateQueries({ queryKey: ["edl-tokens"] });
    },
    onError: (e) => toast.error(e, "Could not create the token"),
  });
  const remove = useMutation({
    mutationFn: (tid: number) => api.deleteEdlToken(tid),
    onSuccess: () => {
      toast.ok("Token revoked. Firewalls using it can no longer pull lists.");
      void qc.invalidateQueries({ queryKey: ["edl-tokens"] });
    },
    onError: (e) => toast.error(e, "Could not revoke the token"),
  });
  return (
    <div className="flex flex-col gap-4">
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <Field label="Token name" htmlFor={`${id}-n`} className="min-w-48 flex-1">
          <TextInput id={`${id}-n`} value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. HQ Palo Alto" maxLength={128} />
        </Field>
        <Field label="Minimum severity in the URLs" htmlFor={`${id}-s`} className="w-48">
          <Select id={`${id}-s`} value={sev} onChange={(e) => setSev(e.target.value)}>
            <option value="critical">critical only</option>
            <option value="high">high and above</option>
            <option value="medium">medium and above</option>
            <option value="low">low and above</option>
          </Select>
        </Field>
        <Button type="submit" variant="primary" busy={create.isPending}>
          Create token
        </Button>
      </form>
      {created?.token && (
        <div className="flex flex-col gap-3 rounded-control bg-bg p-4" role="status">
          <p className="m-0 text-sm">
            <strong>{created.name}</strong> — copy these URLs into your firewall now. For safety the token cannot be shown again; create a new one if you lose it.
          </p>
          <EdlUrls token={created.token} minSeverity={sev} />
        </div>
      )}
      {!compact && (
        <>
          {tokens.isPending && <Loading what="tokens" />}
          {tokens.isError && <ErrorBox error={tokens.error} onRetry={() => void tokens.refetch()} />}
          {tokens.data && tokens.data.length === 0 && !created && (
            <Empty title="No firewall tokens yet">Create a token above, then paste the generated URLs into your firewall. Each firewall can have its own token so you can revoke one without touching others.</Empty>
          )}
          {tokens.data && tokens.data.length > 0 && (
            <ul className="m-0 flex list-none flex-col gap-2 p-0">
              {tokens.data.map((t) => (
                <li key={t.id} className="flex flex-wrap items-center justify-between gap-2 rounded-control bg-bg px-4 py-2.5 text-sm">
                  <span className="flex flex-wrap items-center gap-2">
                    <strong>{t.name}</strong>
                    <span className="text-muted">created {relTime(t.created_at)}</span>
                    {t.last_used_at ? <Badge tone="ok">last pulled {relTime(t.last_used_at)}</Badge> : <Badge>never pulled</Badge>}
                  </span>
                  <ConfirmButton confirmText="Revoke this token?" busy={remove.isPending && remove.variables === t.id} onConfirm={() => remove.mutate(t.id)}>
                    Revoke
                  </ConfirmButton>
                </li>
              ))}
            </ul>
          )}
          <p className="m-0 text-xs text-muted">
            URL pattern: <code>{window.location.origin}/edl/&lt;token&gt;/&lt;ip|cidr|domain|url&gt;.txt?min_severity=high</code>
          </p>
        </>
      )}
    </div>
  );
}
