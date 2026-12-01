/** A form built from catalog `fields[]` metadata, plus an optional write-only secret field. */
import { useId } from "react";
import type { FieldSpec } from "../types";
import { Check, Field, Select, TextArea, TextInput } from "./ui";

export function defaultsOf(fields: FieldSpec[] | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of fields ?? []) if (f.default !== undefined && f.default !== null) out[f.name] = f.default;
  return out;
}

function optionPairs(f: FieldSpec): { value: string; label: string }[] {
  return (f.options ?? []).map((o) => (typeof o === "string" ? { value: o, label: o } : o));
}

export function DynamicFields({ fields, value, onChange }: { fields: FieldSpec[]; value: Record<string, unknown>; onChange: (v: Record<string, unknown>) => void }) {
  const id = useId();
  const set = (k: string, v: unknown) => onChange({ ...value, [k]: v });
  if (!fields.length) return null;
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      {fields.map((f) => {
        const fid = `${id}-${f.name}`;
        const v = value[f.name];
        if (f.type === "bool") {
          return (
            <div key={f.name} className="flex flex-col gap-1 sm:col-span-2">
              <Check checked={Boolean(v ?? f.default)} onChange={(e) => set(f.name, e.target.checked)}>
                {f.label}
              </Check>
              {f.help && <p className="m-0 text-xs text-muted">{f.help}</p>}
            </div>
          );
        }
        const area = f.type === "textarea" || f.multiline === true;
        const wide = area || (f.type === "text" && /url|regex|query|pattern/i.test(f.name));
        return (
          <Field key={f.name} label={f.label} hint={f.required ? "required" : undefined} htmlFor={fid} help={f.help} className={wide ? "sm:col-span-2" : undefined}>
            {f.type === "select" ? (
              <Select id={fid} value={String(v ?? f.default ?? "")} onChange={(e) => set(f.name, e.target.value)}>
                {!f.required && (f.default === undefined || f.default === "") && <option value="">—</option>}
                {optionPairs(f).map((o) => (
                  <option key={o.value} value={o.value}>
                    {o.label}
                  </option>
                ))}
              </Select>
            ) : area ? (
              <TextArea id={fid} value={String(v ?? "")} placeholder={f.placeholder} onChange={(e) => set(f.name, e.target.value)} />
            ) : f.type === "number" ? (
              <TextInput id={fid} type="number" value={v === undefined || v === null ? "" : String(v)} placeholder={f.placeholder} onChange={(e) => set(f.name, e.target.value === "" ? null : Number(e.target.value))} />
            ) : (
              <TextInput id={fid} type={f.type === "password" ? "password" : "text"} autoComplete="off" value={String(v ?? "")} placeholder={f.placeholder ?? (f.default !== undefined ? String(f.default) : undefined)} onChange={(e) => set(f.name, e.target.value)} />
            )}
          </Field>
        );
      })}
    </div>
  );
}

/** Write-only secret: never shows the stored value, only whether one is saved. */
export function SecretField({ label, value, onChange, hasSecret, optional, help }: { label: string; value: string; onChange: (v: string) => void; hasSecret?: boolean; optional?: boolean; help?: React.ReactNode }) {
  const id = useId();
  return (
    <Field label={label} hint={hasSecret ? "· key saved — leave empty to keep it" : optional ? "optional" : undefined} htmlFor={id} help={help}>
      <TextInput id={id} type="password" autoComplete="new-password" spellCheck={false} value={value} placeholder={hasSecret ? "•••••••• (saved)" : "Paste here"} onChange={(e) => onChange(e.target.value)} />
    </Field>
  );
}

/** Drops empty strings so backend defaults apply. */
export function cleanConfig(v: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) if (x !== "" && x !== undefined && x !== null) out[k] = x;
  return out;
}
