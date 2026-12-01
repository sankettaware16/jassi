/** Toasts: every async action reports its result here (role=status / alert). */
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { errorText } from "../api";
import { cn } from "../lib/format";

interface Toast {
  id: number;
  kind: "ok" | "error" | "info";
  text: string;
}

interface ToastApi {
  ok: (text: string) => void;
  error: (e: unknown, prefix?: string) => void;
  info: (text: string) => void;
}

const Ctx = createContext<ToastApi | null>(null);
let seq = 0;

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useCallback((kind: Toast["kind"], text: string) => {
    const id = ++seq;
    setItems((old) => [...old.slice(-3), { id, kind, text }]);
    setTimeout(() => setItems((old) => old.filter((t) => t.id !== id)), kind === "error" ? 8000 : 4000);
  }, []);
  const api = useMemo<ToastApi>(
    () => ({
      ok: (t) => push("ok", t),
      info: (t) => push("info", t),
      error: (e, prefix) => push("error", `${prefix ? `${prefix}: ` : ""}${errorText(e)}`),
    }),
    [push],
  );
  return (
    <Ctx.Provider value={api}>
      {children}
      <div className="pointer-events-none fixed right-4 bottom-4 z-[60] flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2" aria-live="polite">
        {items.map((t) => (
          <div
            key={t.id}
            role={t.kind === "error" ? "alert" : "status"}
            className={cn(
              "toast-in pointer-events-auto flex items-start gap-2 rounded-control border px-4 py-3 text-sm shadow-card",
              t.kind === "ok" && "border-ok/30 bg-ok-soft text-ok",
              t.kind === "error" && "border-danger/30 bg-danger-soft text-danger",
              t.kind === "info" && "border-info/30 bg-info-soft text-info",
            )}
          >
            <span aria-hidden="true">{t.kind === "ok" ? "✓" : t.kind === "error" ? "!" : "i"}</span>
            <span className="min-w-0 flex-1 break-words">{t.text}</span>
            <button type="button" className="cursor-pointer border-0 bg-transparent p-0 text-current opacity-70 hover:opacity-100" aria-label="Dismiss" onClick={() => setItems((old) => old.filter((x) => x.id !== t.id))}>
              ✕
            </button>
          </div>
        ))}
      </div>
    </Ctx.Provider>
  );
}

export function useToast(): ToastApi {
  const v = useContext(Ctx);
  if (!v) throw new Error("ToastProvider missing");
  return v;
}
