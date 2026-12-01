/** Formatting helpers: relative times, numbers, labels. */
export function cn(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}

export function relTime(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "never";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "unknown";
  const s = Math.round((now - t) / 1000);
  const future = s < 0;
  const a = Math.abs(s);
  let text: string;
  if (a < 45) text = "just now";
  else if (a < 3600) text = `${Math.round(a / 60)} min`;
  else if (a < 86400) text = `${Math.round(a / 3600)} h`;
  else if (a < 86400 * 45) text = `${Math.round(a / 86400)} d`;
  else return new Date(iso).toLocaleDateString();
  if (text === "just now") return text;
  return future ? `in ${text}` : `${text} ago`;
}

export function dateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString();
}

export function num(n: number | null | undefined): string {
  return (n ?? 0).toLocaleString();
}

export function duration(start: string, end: string | null): string {
  if (!end) return "—";
  const ms = new Date(end).getTime() - new Date(start).getTime();
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60000)} m ${Math.round((ms % 60000) / 1000)} s`;
}

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export const IOC_TYPES = ["ip", "cidr", "domain", "url"] as const;
export const STATUSES = ["active", "expired", "allowlisted", "false_positive", "revoked"] as const;
export const CATEGORIES = ["c2", "botnet", "ransomware", "malware", "phishing", "exploit", "bruteforce", "scanner", "spam", "anonymizer", "proxy", "suspicious", "compromised"] as const;
export const RELIABILITY: { value: string; label: string; help: string }[] = [
  { value: "A", label: "A · best", help: "Completely reliable: curated, low false positives (e.g. abuse.ch Feodo, Spamhaus DROP)." },
  { value: "B", label: "B · good", help: "Usually reliable: well-run community or vendor feed with review." },
  { value: "C", label: "C · fair", help: "Fairly reliable: useful but occasionally noisy." },
  { value: "D", label: "D · weak", help: "Not usually reliable: automated honeypot or scanner lists; many short-lived entries." },
  { value: "E", label: "E · unknown", help: "Unreliable or unknown quality; counts only as weak corroboration." },
];

export const TYPE_LABEL: Record<string, string> = { ip: "IP address", cidr: "IP range", domain: "Domain", url: "URL" };

export function label(s: string | null | undefined): string {
  if (!s) return "";
  return s.replace(/_/g, " ");
}

export function sevRank(s: string): number {
  const i = (SEVERITIES as readonly string[]).indexOf(s);
  return i < 0 ? 99 : i;
}

export function scheduleText(min: number): string {
  if (!min) return "manual only";
  if (min < 60) return `every ${min} min`;
  if (min % 1440 === 0) return min === 1440 ? "daily" : `every ${min / 1440} days`;
  if (min % 60 === 0) return min === 60 ? "hourly" : `every ${min / 60} h`;
  return `every ${min} min`;
}

export const SCHEDULES = [15, 30, 60, 120, 240, 360, 720, 1440];
