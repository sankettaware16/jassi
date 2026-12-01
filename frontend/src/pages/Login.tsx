/** The landing page: what Jassi does on the left, sign in on the right. */
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { api, errorText } from "../api";
import { useMe, useSetupStatus } from "../lib/session";

const POINTS = [
  ["Collects", "Malicious IPs, ranges, domains and URLs from 20+ free threat-intel sources — abuse.ch, AbuseIPDB, AlienVault OTX, Spamhaus, Tor exits and more — on a schedule."],
  ["Decides", "Removes duplicates and scores each indicator by how many independent, reliable sources report it and how fresh it is. Severity follows the score; old entries expire on their own."],
  ["Delivers", "Sends the result to Elasticsearch / ELK, webhooks and syslog, and publishes block lists your firewalls pull — with unblock lists when an entry leaves."],
];

export function Login() {
  const setup = useSetupStatus();
  const me = useMe();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const id = useId();
  const next = params.get("next");
  const target = next && next.startsWith("/") && !next.startsWith("//") ? next : "/";
  useEffect(() => {
    document.title = "Sign in · Jassi";
  }, []);
  if (setup.data?.needs_setup) return <Navigate to="/setup" replace />;
  if (me.data) return <Navigate to={target} replace />;
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    setError(null);
    if (!username.trim() || !password) {
      setError("Enter your username and password.");
      return;
    }
    setBusy(true);
    try {
      const who = await api.login(username.trim(), password);
      qc.setQueryData(["me"], who && typeof who === "object" && "username" in who ? who : await api.me());
      navigate(target, { replace: true });
    } catch (err) {
      setError(errorText(err).includes("session has ended") ? "Wrong username or password." : errorText(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="setup grid min-h-screen lg:grid-cols-[1.15fr_1fr]">
      <section className="cine flex flex-col justify-center gap-10 px-6 py-16 sm:px-12 lg:px-16">
        <div className="setup-chapter flex max-w-2xl flex-col gap-6">
          <span className="flex items-center gap-3">
            <img src="/jassi-avatar.png" alt="" width={44} height={44} className="size-11 rounded-full object-cover" />
            <span className="text-sm font-semibold tracking-[0.2em]">Jassi</span>
          </span>
          <h1 className="setup-h">
            <span className="setup-grad">Threat intel that blocks what matters.</span>
          </h1>
          <p className="setup-sub">Undercover in hostile feeds, first-line intel for your network. One pipeline from free threat-intel sources to your SIEM and firewalls. Scored, de-duplicated and kept fresh — set up in minutes, no code.</p>
        </div>
        <figure className="m-0 max-w-2xl overflow-hidden rounded-3xl">
          <img src="/jassi.jpg" alt="Illustration of Jassi, the undercover agent this tool is named after" className="block h-56 w-full object-cover object-[50%_30%] sm:h-72" />
        </figure>
        <ul className="m-0 grid max-w-2xl list-none gap-3 p-0">
          {POINTS.map(([h, t]) => (
            <li key={h} className="setup-tile flex flex-col gap-1">
              <span className="text-lg font-semibold">{h}</span>
              <span className="text-[0.9375rem] text-(--s-muted)">{t}</span>
            </li>
          ))}
        </ul>
        <p className="m-0 text-sm text-(--s-muted)">Includes Jassi DarkWatch: monitoring of your domains, emails and brands on dark-web and leak sources.</p>
      </section>
      <section className="flex items-center justify-center px-6 py-16">
        <form onSubmit={submit} className="setup-chapter flex w-full max-w-sm flex-col gap-5" aria-labelledby={`${id}-h`} noValidate>
          <h2 id={`${id}-h`} className="m-0 text-[2rem] leading-tight font-semibold tracking-tight">
            Sign in
          </h2>
          <div>
            <label htmlFor={`${id}-u`} className="setup-label">
              Username
            </label>
            <input id={`${id}-u`} className="setup-input" autoComplete="username" autoFocus value={username} onChange={(e) => setUsername(e.target.value)} />
          </div>
          <div>
            <label htmlFor={`${id}-p`} className="setup-label">
              Password
            </label>
            <input id={`${id}-p`} className="setup-input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </div>
          {error && (
            <p role="alert" className="setup-error">
              {error}
            </p>
          )}
          <button type="submit" className="setup-pill" aria-disabled={busy}>
            {busy ? "Signing in…" : "Sign in"}
          </button>
          <p className="m-0 text-sm text-(--s-muted)">Forgot the password? An administrator can add a new account under Settings → Users.</p>
        </form>
      </section>
    </div>
  );
}
