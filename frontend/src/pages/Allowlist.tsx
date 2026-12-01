/** Allowlist: entries that must never be delivered, plus the built-in safety list explanation. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { api } from "../api";
import { useToast } from "../components/toast";
import { Badge, Button, Card, CardTitle, ConfirmButton, Empty, ErrorBox, Field, Loading, PageHeader, Select, TextInput } from "../components/ui";
import { dateTime, IOC_TYPES, relTime, TYPE_LABEL } from "../lib/format";
import { useIsAdmin } from "../lib/session";
import type { IocType } from "../types";

export function AllowlistPage() {
  const qc = useQueryClient();
  const toast = useToast();
  const admin = useIsAdmin();
  const id = useId();
  const list = useQuery({ queryKey: ["allowlist"], queryFn: api.allowlist });
  const [type, setType] = useState<IocType>("domain");
  const [value, setValue] = useState("");
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState("");
  const [filter, setFilter] = useState("");
  useEffect(() => {
    document.title = "Allowlist · Jassi";
  }, []);
  const add = useMutation({
    mutationFn: () => api.addAllow({ type, value: value.trim(), reason: reason.trim(), expires_at: expires ? new Date(`${expires}T23:59:59`).toISOString() : null }),
    onSuccess: () => {
      toast.ok(`${value.trim()} allowlisted. Matching indicators leave block lists at the next maintenance run.`);
      setValue("");
      setReason("");
      setExpires("");
      void qc.invalidateQueries({ queryKey: ["allowlist"] });
    },
    onError: (e) => toast.error(e, "Could not add"),
  });
  const del = useMutation({
    mutationFn: (eid: number) => api.deleteAllow(eid),
    onSuccess: () => {
      toast.ok("Entry removed. Feeds can list it again from their next run.");
      void qc.invalidateQueries({ queryKey: ["allowlist"] });
    },
    onError: (e) => toast.error(e, "Could not remove"),
  });
  const rows = (list.data ?? []).filter((r) => !filter || `${r.value} ${r.reason ?? ""}`.toLowerCase().includes(filter.toLowerCase()));
  return (
    <>
      <PageHeader title="Allowlist" sub="Addresses, ranges and domains Jassi must never block — your own networks, partners, CDNs and SaaS. A domain also covers all its sub-domains; a range covers every IP in it." />
      {admin && (
        <Card>
          <CardTitle>Add an entry</CardTitle>
          <form
            className="grid gap-3 md:grid-cols-[10rem_1fr_1fr_11rem_auto] md:items-end"
            onSubmit={(e) => {
              e.preventDefault();
              if (!value.trim()) return toast.error(new Error("Enter the value to allowlist."));
              if (reason.trim().length < 3) return toast.error(new Error("Give a short reason so others know why."));
              add.mutate();
            }}
          >
            <Field label="Type" htmlFor={`${id}-t`}>
              <Select id={`${id}-t`} value={type} onChange={(e) => setType(e.target.value as IocType)}>
                {IOC_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {TYPE_LABEL[t]}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Value" htmlFor={`${id}-v`}>
              <TextInput id={`${id}-v`} value={value} onChange={(e) => setValue(e.target.value)} placeholder={{ ip: "203.0.113.10", cidr: "203.0.113.0/24", domain: "example.com", url: "https://example.com/path" }[type]} maxLength={2000} />
            </Field>
            <Field label="Reason" htmlFor={`${id}-r`}>
              <TextInput id={`${id}-r`} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. our office egress IP" maxLength={500} />
            </Field>
            <Field label="Expires" hint="optional" htmlFor={`${id}-e`}>
              <TextInput id={`${id}-e`} type="date" value={expires} onChange={(e) => setExpires(e.target.value)} />
            </Field>
            <Button type="submit" variant="primary" busy={add.isPending}>
              Add
            </Button>
          </form>
        </Card>
      )}
      <Card>
        <CardTitle>Built-in safety list</CardTitle>
        <p className="m-0 text-sm text-muted">
          Even without entries here, Jassi never delivers private and reserved ranges (10.0.0.0/8, 192.168.0.0/16, 127.0.0.0/8, multicast…), public DNS resolvers (8.8.8.8, 1.1.1.1, 9.9.9.9…) and critical domains (google.com, microsoft.com, windowsupdate.com, apple.com…). This prevents the classic outage where a feed lists a resolver and the firewall blocks DNS.
        </p>
      </Card>
      <section className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="section-h">Your entries {list.data && <span className="text-base font-normal text-muted">({list.data.length})</span>}</h2>
          <TextInput type="search" aria-label="Filter entries" placeholder="Filter…" value={filter} onChange={(e) => setFilter(e.target.value)} className="max-w-xs" />
        </div>
        {list.isPending && <Loading what="the allowlist" />}
        {list.isError && <ErrorBox error={list.error} onRetry={() => void list.refetch()} />}
        {list.data && list.data.length === 0 && <Empty title="No entries yet">Add your public IP ranges and your own domains first, so a feed mistake can never block your own services.</Empty>}
        {rows.length > 0 && (
          <div className="overflow-x-auto rounded-card bg-surface">
            <table className="w-full border-collapse text-sm">
              <caption className="sr-only">Allowlist entries</caption>
              <thead>
                <tr className="text-xs text-muted">
                  {["Type", "Value", "Reason", "Added", "Expires", ""].map((h) => (
                    <th key={h} scope="col" className="border-b border-border px-3 py-2 text-left font-medium">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id} className="border-b border-border last:border-b-0">
                    <td className="px-3 py-2">
                      <Badge>{r.type}</Badge>
                    </td>
                    <td className="px-3 py-2 font-mono text-[0.8125rem] break-all">{r.value}</td>
                    <td className="px-3 py-2">{r.reason || "—"}</td>
                    <td className="px-3 py-2 whitespace-nowrap text-muted" title={dateTime(r.created_at)}>
                      {relTime(r.created_at)}
                      {r.created_by ? ` by ${r.created_by}` : ""}
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap">{r.expires_at ? relTime(r.expires_at) : "never"}</td>
                    <td className="px-3 py-2 text-right">
                      {admin && (
                        <ConfirmButton confirmText="Remove?" busy={del.isPending && del.variables === r.id} onConfirm={() => del.mutate(r.id)}>
                          Remove
                        </ConfirmButton>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
