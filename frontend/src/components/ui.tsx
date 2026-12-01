/** UI primitives: pill buttons, soft tiles, labelled fields, chips with text. */
import { useEffect, useId, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { cn } from "../lib/format";

type Variant = "primary" | "secondary" | "ghost" | "danger";
type Size = "sm" | "md" | "lg";
const VARIANT: Record<Variant, string> = {
  primary: "border-accent bg-accent px-4 text-accent-fg hover:border-accent-hover hover:bg-accent-hover",
  secondary: "border-transparent bg-surface-2 text-text hover:bg-surface-3",
  ghost: "border-transparent bg-transparent text-link hover:bg-surface-2",
  danger: "border-danger bg-danger text-bg hover:opacity-90",
};
const SIZE: Record<Size, string> = { sm: "min-h-7 px-3 text-[0.8125rem]", md: "", lg: "min-h-11 px-5 text-base" };

export type ButtonProps = ComponentProps<"button"> & { variant?: Variant; size?: Size; busy?: boolean };

/** A pill button. `busy` keeps focus (aria-disabled) and shows a spinner. */
export function Button({ className, variant = "secondary", size = "md", type = "button", busy = false, children, onClick, disabled, ...props }: ButtonProps) {
  return (
    <button
      type={type}
      aria-disabled={busy || undefined}
      disabled={disabled}
      onClick={(e) => {
        if (busy) {
          e.preventDefault();
          return;
        }
        onClick?.(e);
      }}
      className={cn(
        "inline-flex min-h-8 cursor-pointer items-center justify-center gap-1.5 rounded-full border px-3.5 text-sm font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-55 aria-disabled:cursor-wait aria-disabled:opacity-70",
        VARIANT[variant],
        SIZE[size],
        className,
      )}
      {...props}
    >
      {busy && <span className="spin" aria-hidden="true" />}
      {children}
    </button>
  );
}

export function Card({ className, ...props }: ComponentProps<"section">) {
  return <section className={cn("rounded-card bg-surface p-5", className)} {...props} />;
}

export function CardTitle({ className, ...props }: ComponentProps<"h2">) {
  return <h2 className={cn("m-0 mb-2 text-[1.0625rem] font-semibold", className)} {...props} />;
}

export function PageHeader({ title, sub, actions }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4">
      <div className="flex min-w-0 flex-col gap-2">
        <h1 className="page-h">{title}</h1>
        {sub && <p className="page-sub">{sub}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

const CONTROL = "min-h-9 w-full rounded-control border border-border-strong bg-bg px-3 py-1.5 text-sm text-text placeholder:text-muted disabled:opacity-55";

export function Field({ label, hint, htmlFor, children, className, help }: { label: ReactNode; hint?: ReactNode; htmlFor: string; children: ReactNode; className?: string; help?: ReactNode }) {
  return (
    <div className={cn("flex flex-col gap-1", className)}>
      <label htmlFor={htmlFor} className="text-sm font-medium">
        {label}
        {hint && <span className="ml-1 font-normal text-muted">{hint}</span>}
      </label>
      {children}
      {help && <p className="m-0 text-xs text-muted">{help}</p>}
    </div>
  );
}

export function TextInput({ className, ...props }: ComponentProps<"input">) {
  return <input className={cn(CONTROL, className)} {...props} />;
}

export function TextArea({ className, ...props }: ComponentProps<"textarea">) {
  return <textarea className={cn(CONTROL, "min-h-16", className)} {...props} />;
}

export function Select({ className, ...props }: ComponentProps<"select">) {
  return <select className={cn(CONTROL, "pr-7", className)} {...props} />;
}

export function Check({ className, children, ...props }: ComponentProps<"input"> & { children: ReactNode }) {
  return (
    <label className={cn("inline-flex min-h-6 cursor-pointer items-center gap-1.5 text-sm", className)}>
      <input type="checkbox" className="size-4 accent-accent" {...props} />
      {children}
    </label>
  );
}

export function Switch({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return <button type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled} className="switch disabled:opacity-50" onClick={() => onChange(!checked)} />;
}

export type Tone = "neutral" | "critical" | "high" | "medium" | "low" | "ok" | "warn" | "danger" | "info";
const TONE: Record<Tone, string> = {
  neutral: "border-transparent bg-surface-2 text-text",
  critical: "border-critical/25 bg-critical-soft text-critical",
  high: "border-high/25 bg-high-soft text-high",
  medium: "border-medium/25 bg-medium-soft text-medium",
  low: "border-low/25 bg-low-soft text-low",
  ok: "border-ok/25 bg-ok-soft text-ok",
  warn: "border-warn/25 bg-warn-soft text-warn",
  danger: "border-danger/25 bg-danger-soft text-danger",
  info: "border-info/25 bg-info-soft text-info",
};

export function Badge({ tone = "neutral", className, ...props }: ComponentProps<"span"> & { tone?: Tone }) {
  return <span className={cn("inline-flex items-center gap-1 rounded-full border px-2 py-px text-xs font-medium whitespace-nowrap", TONE[tone], className)} {...props} />;
}

const SEV_TONE: Record<string, Tone> = { critical: "critical", high: "high", medium: "medium", low: "low", info: "neutral" };

/** Severity: colour plus its word, always. */
export function SeverityBadge({ severity, overridden }: { severity: string | null | undefined; overridden?: boolean }) {
  const key = (severity ?? "").toLowerCase();
  return (
    <Badge tone={SEV_TONE[key] ?? "neutral"} title={overridden ? "Set by an analyst" : undefined}>
      {key || "unknown"}
      {overridden && <span aria-label="set by an analyst">✎</span>}
    </Badge>
  );
}

const STATUS_TONE: Record<string, Tone> = {
  ok: "ok", active: "ok", running: "info", queued: "info", error: "danger", never: "neutral", expired: "neutral",
  allowlisted: "low", false_positive: "warn", revoked: "neutral", new: "high", acknowledged: "info", resolved: "ok",
};
const STATUS_TEXT: Record<string, string> = { ok: "healthy", never: "not run yet", false_positive: "false positive" };

export function StatusPill({ status, text }: { status: string; text?: string }) {
  return <Badge tone={STATUS_TONE[status] ?? "neutral"}>{text ?? STATUS_TEXT[status] ?? status.replace(/_/g, " ")}</Badge>;
}

const DOT: Record<string, string> = { ok: "bg-ok", error: "bg-danger", running: "bg-info", queued: "bg-info", never: "bg-viz-rest" };

export function StatusDot({ status, enabled = true }: { status: string; enabled?: boolean }) {
  return <span className={cn("dot", enabled ? (DOT[status] ?? "bg-viz-rest") : "bg-viz-rest")} aria-hidden="true" />;
}

export function ScoreBar({ score, severity }: { score: number; severity?: string }) {
  const color = { critical: "bg-viz-critical", high: "bg-viz-high", medium: "bg-viz-medium", low: "bg-viz-low" }[severity ?? ""] ?? "bg-viz-rest";
  return (
    <span className="inline-flex items-center gap-2" title={`Score ${score} of 100`}>
      <span className="h-1.5 w-16 overflow-hidden rounded-full bg-viz-track" aria-hidden="true">
        <span className={cn("block h-full rounded-full", color)} style={{ width: `${Math.max(2, Math.min(100, score))}%` }} />
      </span>
      <span className="text-sm tabular-nums">{score}</span>
    </span>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-start gap-2 rounded-card bg-surface p-6">
      <p className="m-0 text-[1.0625rem] font-semibold">{title}</p>
      {children && <div className="m-0 max-w-2xl text-sm text-muted">{children}</div>}
      {action}
    </div>
  );
}

export function Loading({ what }: { what: string }) {
  return (
    <p className="m-0 flex items-center gap-2 p-4 text-sm text-muted" aria-busy="true">
      <span className="spin" aria-hidden="true" /> Loading {what}…
    </p>
  );
}

export function ErrorBox({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const msg = error instanceof Error ? error.message : "Something went wrong.";
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-card bg-danger-soft px-4 py-3 text-sm text-danger">
      <p className="m-0">{msg}</p>
      {onRetry && (
        <Button size="sm" onClick={onRetry}>
          Try again
        </Button>
      )}
    </div>
  );
}

export function Notice({ tone = "info", children }: { tone?: "info" | "warn" | "ok" | "danger"; children: ReactNode }) {
  const cls = { info: "bg-info-soft text-info", warn: "bg-warn-soft text-warn", ok: "bg-ok-soft text-ok", danger: "bg-danger-soft text-danger" }[tone];
  return <div className={cn("rounded-control px-4 py-3 text-sm", cls)}>{children}</div>;
}

/** A modal dialog with focus trap-lite: focuses the first control, Esc closes. */
export function Modal({ open, onClose, title, children, wide }: { open: boolean; onClose: () => void; title: string; children: ReactNode; wide?: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const id = useId();
  useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    const t = setTimeout(() => box.current?.querySelector<HTMLElement>("input,select,textarea,button:not([data-close])")?.focus(), 30);
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    document.addEventListener("keydown", key);
    return () => {
      clearTimeout(t);
      document.removeEventListener("keydown", key);
      prev?.focus?.();
    };
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/40 p-4 sm:items-center" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div ref={box} role="dialog" aria-modal="true" aria-labelledby={id} className={cn("toast-in flex w-full flex-col gap-4 rounded-card border border-border bg-raised p-6 text-text shadow-card", wide ? "max-w-3xl" : "max-w-lg")}>
        <div className="flex items-start justify-between gap-3">
          <h2 id={id} className="m-0 text-lg font-semibold">
            {title}
          </h2>
          <button type="button" data-close className="cursor-pointer rounded-full border-0 bg-surface-2 px-2.5 py-0.5 text-muted hover:bg-surface-3" onClick={onClose} aria-label="Close">
            ✕
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

/** A confirm button: asks once inline before doing something destructive. */
export function ConfirmButton({ children, confirmText = "Are you sure?", onConfirm, busy, size = "sm", variant = "ghost" }: { children: ReactNode; confirmText?: string; onConfirm: () => void; busy?: boolean; size?: Size; variant?: Variant }) {
  const [asking, setAsking] = useState(false);
  if (asking) {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm">
        <span className="text-muted">{confirmText}</span>
        <Button
          size={size}
          variant="danger"
          busy={busy}
          onClick={() => {
            onConfirm();
            setAsking(false);
          }}
        >
          Yes
        </Button>
        <Button size={size} onClick={() => setAsking(false)}>
          No
        </Button>
      </span>
    );
  }
  return (
    <Button size={size} variant={variant} busy={busy} onClick={() => setAsking(true)}>
      {children}
    </Button>
  );
}

export function CopyField({ value, label }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex min-w-0 items-center gap-2">
      <code className="min-w-0 flex-1 truncate rounded-control bg-bg px-3 py-1.5 text-xs" title={value} aria-label={label}>
        {value}
      </code>
      <Button
        size="sm"
        onClick={() => {
          void navigator.clipboard?.writeText(value).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          });
        }}
      >
        {copied ? "Copied" : "Copy"}
      </Button>
    </div>
  );
}

export function Tabs<T extends string>({ value, onChange, tabs }: { value: T; onChange: (v: T) => void; tabs: { value: T; label: string }[] }) {
  return (
    <div role="tablist" className="inline-flex flex-wrap gap-1 rounded-full bg-surface p-1">
      {tabs.map((t) => (
        <button
          key={t.value}
          type="button"
          role="tab"
          aria-selected={value === t.value}
          className="cursor-pointer rounded-full border-0 bg-transparent px-4 py-1.5 text-sm text-text aria-selected:bg-bg aria-selected:font-semibold aria-selected:shadow-sm"
          onClick={() => onChange(t.value)}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

export function Kpi({ label, value, hint, tone, to }: { label: string; value: ReactNode; hint?: ReactNode; tone?: "critical" | "high" | "ok" | "info"; to?: string }) {
  const color = tone ? { critical: "text-critical", high: "text-high", ok: "text-ok", info: "text-info" }[tone] : "";
  const body = (
    <>
      <p className="m-0 text-sm text-muted">{label}</p>
      <p className={cn("m-0 text-[2rem] leading-tight font-semibold tracking-tight tabular-nums", color)}>{value}</p>
      {hint && <p className="m-0 text-xs text-muted">{hint}</p>}
    </>
  );
  const cls = "tile-kpi flex flex-col gap-1 text-text no-underline";
  return to ? (
    <Link to={to} className={cn(cls, "tile-link")} aria-label={`${label}: ${typeof value === "string" || typeof value === "number" ? value : ""}. Show these indicators`}>
      {body}
    </Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}

export function Pager({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-muted">
      <span>
        {total === 0 ? "No results" : `${((page - 1) * pageSize + 1).toLocaleString()}–${Math.min(page * pageSize, total).toLocaleString()} of ${total.toLocaleString()}`}
      </span>
      <span className="flex items-center gap-1">
        <Button size="sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
          ‹ Previous
        </Button>
        <span className="px-2 tabular-nums">
          Page {page} of {pages.toLocaleString()}
        </span>
        <Button size="sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>
          Next ›
        </Button>
      </span>
    </div>
  );
}
