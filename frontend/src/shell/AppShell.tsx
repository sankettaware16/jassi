/** The app frame: side nav (rail on tablets, sheet on phones), header with search and account. */
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { api } from "../api";
import { useToast } from "../components/toast";
import { cn } from "../lib/format";
import { useMe } from "../lib/session";
import { NavIcon } from "./icons";
import { SECTIONS } from "./nav";

const ITEM =
  "flex min-h-9 items-center gap-2.5 rounded-control px-3 text-[0.9375rem] text-text no-underline transition-colors hover:bg-surface-2 aria-[current=page]:bg-surface-2 aria-[current=page]:font-semibold";

function Nav({ onPick }: { onPick?: () => void }) {
  const me = useMe();
  const admin = me.data?.role === "admin";
  return (
    <nav aria-label="Main" className="flex flex-col gap-4">
      {SECTIONS.map((s) => (
        <section key={s.title} aria-label={s.title}>
          <p className="m-0 mb-1 px-3 text-xs font-semibold tracking-wide text-muted uppercase">{s.title}</p>
          <ul className="m-0 flex list-none flex-col gap-0.5 p-0">
            {s.items
              .filter((i) => !i.admin || admin)
              .map((i) => (
                <li key={i.to}>
                  <NavLink to={i.to} end={i.to === "/" || i.to === "/darkwatch"} title={i.hint} className={ITEM} onClick={onPick}>
                    <NavIcon name={i.icon} />
                    <span className="truncate">{i.label}</span>
                  </NavLink>
                </li>
              ))}
          </ul>
        </section>
      ))}
    </nav>
  );
}

function HeaderSearch() {
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  useEffect(() => {
    const press = (e: KeyboardEvent) => {
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
      const t = e.target as HTMLElement | null;
      if (t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName))) return;
      e.preventDefault();
      document.querySelector<HTMLInputElement>("[data-search-box]")?.focus();
    };
    document.addEventListener("keydown", press);
    return () => document.removeEventListener("keydown", press);
  }, []);
  return (
    <form
      role="search"
      className="flex min-w-0 flex-1"
      onSubmit={(e) => {
        e.preventDefault();
        const v = q.trim();
        navigate(v ? `/indicators?q=${encodeURIComponent(v)}` : "/indicators");
        setQ("");
      }}
    >
      <input
        type="search"
        value={q}
        onChange={(e) => setQ(e.target.value)}
        placeholder="Search an IP, domain or URL…  ( / )"
        aria-label="Search indicators"
        data-search-box
        maxLength={300}
        className="min-h-9 w-full max-w-md rounded-full border border-transparent bg-surface px-4 text-sm text-text placeholder:text-muted hover:bg-surface-2"
      />
    </form>
  );
}

function Account() {
  const me = useMe();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  if (!me.data) return null;
  return (
    <span className="flex items-center gap-2 text-sm">
      <span className="hidden text-muted md:inline">
        {me.data.username} · {me.data.role}
      </span>
      <button
        type="button"
        className="inline-flex min-h-8 cursor-pointer items-center rounded-full border-0 bg-surface-2 px-3 text-sm text-text hover:bg-surface-3"
        aria-disabled={busy}
        onClick={async () => {
          if (busy) return;
          setBusy(true);
          try {
            await api.logout();
          } catch (e) {
            toast.error(e, "Sign out");
          }
          qc.clear();
          navigate("/login", { replace: true });
        }}
      >
        Sign out
      </button>
    </span>
  );
}

export function AppShell() {
  const [sheet, setSheet] = useState(false);
  const loc = useLocation();
  useEffect(() => setSheet(false), [loc.pathname]);
  return (
    <div className="min-h-screen md:grid md:grid-cols-[15rem_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:rounded-control focus:bg-surface focus:p-2">
        Skip to content
      </a>
      <aside className="hidden bg-surface md:sticky md:top-0 md:block md:h-screen md:overflow-y-auto">
        <div className="px-5 pt-5 pb-4">
          <NavLink to="/" className="flex items-center gap-3 text-text no-underline">
            <img src="/jassi-avatar.png" alt="" width={40} height={40} className="size-10 rounded-full object-cover" />
            <span className="flex flex-col gap-0.5">
              <span className="text-sm font-semibold tracking-[0.2em]">Jassi</span>
              <span className="text-xs text-muted">threat-intel pipeline</span>
            </span>
          </NavLink>
        </div>
        <div className="px-2.5 pb-6">
          <Nav />
        </div>
      </aside>
      {sheet && (
        <div className="fixed inset-0 z-40 bg-black/40 md:hidden" onClick={() => setSheet(false)}>
          <div className="drawer-in h-full w-72 overflow-y-auto bg-surface p-3" onClick={(e) => e.stopPropagation()}>
            <p className="m-0 px-3 pt-2 pb-4 text-sm font-semibold tracking-[0.2em]">Jassi</p>
            <Nav onPick={() => setSheet(false)} />
          </div>
        </div>
      )}
      <div className="flex min-w-0 flex-col">
        <header className={cn("glass sticky top-0 z-30 flex h-14 items-center gap-3 px-4 sm:px-8")}>
          <button type="button" className="inline-flex cursor-pointer items-center rounded-control border-0 bg-transparent p-1 text-text md:hidden" aria-label="Open menu" aria-expanded={sheet} onClick={() => setSheet(true)}>
            <NavIcon name="Menu" />
          </button>
          <HeaderSearch />
          <span className="ml-auto">
            <Account />
          </span>
        </header>
        <main id="main" tabIndex={-1} key={loc.pathname} className="page-in mx-auto flex w-full max-w-[80rem] flex-col gap-6 px-4 pt-2 pb-24 focus:outline-none sm:px-8 sm:pt-4 sm:pb-12">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
