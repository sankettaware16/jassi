/** Typed client for the Jassi API: same-origin cookie session, CSRF header on every request. */
import type {
  AllowCreate, AllowEntry, AuditEntry, Connector, ConnectorCreate, ConnectorMeta, ConnectorPatch, Dashboard,
  DwAsset, DwFinding, DwSummary, EdlToken, EnrichResult, FindingStatus, Ioc, IocDetail, IocPatch, IocQuery,
  KibanaSetupResult, ListResult, Me, NotifyChannel, NotifyCreate, NotifyMeta, Output, OutputCreate, OutputMeta, OutputPatch, Run,
  SetupStatus, Settings, TestResult, User,
} from "./types";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const PLAIN: Record<number, string> = {
  400: "The request was not accepted.",
  401: "Your session has ended. Please sign in again.",
  403: "You are not allowed to do this. Ask an administrator.",
  404: "That item no longer exists.",
  409: "That already exists.",
  422: "Some fields are missing or not valid.",
  429: "Too many requests. Wait a moment and try again.",
  500: "Jassi hit an internal error. Check Activity for details.",
  502: "Jassi could not reach the server.",
  503: "Jassi is starting or unavailable. Try again shortly.",
};

function detailText(detail: unknown): string | null {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const parts = detail.map((d) => {
      if (d && typeof d === "object" && "msg" in d) {
        const loc = Array.isArray((d as { loc?: unknown[] }).loc) ? (d as { loc: unknown[] }).loc.filter((x) => x !== "body").join(".") : "";
        return `${loc ? `${loc}: ` : ""}${String((d as { msg: unknown }).msg)}`;
      }
      return String(d);
    });
    return parts.join("; ");
  }
  return null;
}

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void): void {
  onUnauthorized = fn;
}

type Query = Record<string, string | number | boolean | null | undefined>;

export function qs(params?: Query): string {
  if (!params) return "";
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

async function raw(method: string, path: string, body?: unknown): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: { "X-Requested-With": "jassi", Accept: "application/json", ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, "Cannot reach Jassi. Check that the service is running and your network is up.");
  }
  if (!res.ok) {
    let msg: string | null = null;
    try {
      const data = await res.json();
      msg = detailText(data?.detail);
    } catch {
      msg = null;
    }
    if (res.status === 401 && !path.startsWith("/api/auth/login")) onUnauthorized();
    throw new ApiError(res.status, msg ?? PLAIN[res.status] ?? `Request failed (${res.status}).`);
  }
  return res;
}

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await raw(method, path, body);
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

const get = <T>(path: string, q?: Query) => request<T>("GET", path + qs(q));
const post = <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {});
const patch = <T>(path: string, body: unknown) => request<T>("PATCH", path, body);
const put = <T>(path: string, body: unknown) => request<T>("PUT", path, body);
const del = <T = void>(path: string) => request<T>("DELETE", path);

/** Accepts a bare array or {items}. */
export function asList<T>(data: T[] | ListResult<T> | { items: T[] } | undefined | null): T[] {
  if (!data) return [];
  if (Array.isArray(data)) return data;
  return data.items ?? [];
}

const enc = encodeURIComponent;

/** Download a file through fetch so the CSRF header and cookie go with it. */
export async function download(path: string, fallbackName: string): Promise<void> {
  const res = await raw("GET", path);
  const blob = await res.blob();
  const cd = res.headers.get("Content-Disposition") ?? "";
  const m = /filename="?([^";]+)"?/.exec(cd);
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = m?.[1] ?? fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

export const api = {
  health: () => get<{ status: string }>("/api/health"),
  setupStatus: () => get<SetupStatus>("/api/setup/status"),
  setup: (username: string, password: string) => post<Me>("/api/setup", { username, password }),
  login: (username: string, password: string) => post<Me>("/api/auth/login", { username, password }),
  logout: () => post<void>("/api/auth/logout"),
  me: () => get<Me>("/api/auth/me"),

  dashboard: () => get<Dashboard>("/api/dashboard"),

  iocs: (q: IocQuery) => get<ListResult<Ioc>>("/api/iocs", q as Query),
  ioc: (id: number) => get<IocDetail>(`/api/iocs/${id}`),
  patchIoc: (id: number, body: IocPatch) => patch<Ioc>(`/api/iocs/${id}`, body),
  allowlistIoc: (id: number, reason: string) => post<AllowEntry>(`/api/iocs/${id}/allowlist`, { reason }),
  exportIocs: (format: "csv" | "json" | "stix", q: IocQuery) => download(`/api/iocs/export${qs({ ...(q as Query), page: undefined, page_size: undefined, format })}`, `jassi-indicators.${format === "stix" ? "stix.json" : format}`),

  connectorCatalog: () => get<ConnectorMeta[] | ListResult<ConnectorMeta>>("/api/connectors/catalog").then(asList),
  connectors: () => get<Connector[] | ListResult<Connector>>("/api/connectors").then(asList),
  createConnector: (body: ConnectorCreate) => post<Connector>("/api/connectors", body),
  patchConnector: (id: number, body: ConnectorPatch) => patch<Connector>(`/api/connectors/${id}`, body),
  deleteConnector: (id: number) => del(`/api/connectors/${id}`),
  testConnector: (id: number) => post<TestResult>(`/api/connectors/${id}/test`),
  runConnector: (id: number) => post<unknown>(`/api/connectors/${id}/run`),
  testNewConnector: (kind: string, config: Record<string, unknown>, secret: string | null) => post<TestResult>("/api/connectors/test-new", { kind, config, secret }),

  outputCatalog: () => get<OutputMeta[] | ListResult<OutputMeta>>("/api/outputs/catalog").then(asList),
  outputs: () => get<Output[] | ListResult<Output>>("/api/outputs").then(asList),
  createOutput: (body: OutputCreate) => post<Output>("/api/outputs", body),
  patchOutput: (id: number, body: OutputPatch) => patch<Output>(`/api/outputs/${id}`, body),
  deleteOutput: (id: number) => del(`/api/outputs/${id}`),
  testOutput: (id: number) => post<TestResult>(`/api/outputs/${id}/test`),
  syncOutput: (id: number) => post<unknown>(`/api/outputs/${id}/sync`),
  resyncOutput: (id: number) => post<unknown>(`/api/outputs/${id}/resync`),
  setupKibana: (id: number) => post<KibanaSetupResult>(`/api/outputs/${id}/kibana`),
  testNewOutput: (kind: string, config: Record<string, unknown>, secret: string | null) => post<TestResult>("/api/outputs/test-new", { kind, config, secret }),

  allowlist: () => get<AllowEntry[] | ListResult<AllowEntry>>("/api/allowlist").then(asList),
  addAllow: (body: AllowCreate) => post<AllowEntry>("/api/allowlist", body),
  deleteAllow: (id: number) => del(`/api/allowlist/${id}`),

  settings: () => get<Settings>("/api/settings"),
  saveSettings: (body: Partial<Settings>) => put<Settings>("/api/settings", body),

  runs: (q: { job?: string; status?: string; page?: number; page_size?: number }) => get<ListResult<Run>>("/api/runs", q),
  audit: (q: { page?: number; page_size?: number; q?: string }) => get<ListResult<AuditEntry>>("/api/audit", q),

  edlTokens: () => get<EdlToken[] | ListResult<EdlToken>>("/api/edl-tokens").then(asList),
  createEdlToken: (name: string) => post<EdlToken>("/api/edl-tokens", { name }),
  deleteEdlToken: (id: number) => del(`/api/edl-tokens/${id}`),

  enrich: (type: string, value: string, refresh = false) => get<EnrichResult>(`/api/enrich/${enc(type)}/${enc(value)}`, { refresh: refresh || undefined }),

  users: () => get<User[] | ListResult<User>>("/api/users").then(asList),
  createUser: (body: { username: string; password: string; role: "admin" | "analyst" }) => post<User>("/api/users", body),
  deleteUser: (id: number) => del(`/api/users/${id}`),

  dwAssets: () => get<DwAsset[] | ListResult<DwAsset>>("/api/darkweb/assets").then(asList),
  addDwAsset: (kind: DwAsset["kind"], value: string) => post<DwAsset>("/api/darkweb/assets", { kind, value }),
  deleteDwAsset: (id: number) => del(`/api/darkweb/assets/${id}`),
  dwFindings: (q: { status?: string; severity?: string; source?: string; q?: string; page?: number; page_size?: number }) => get<ListResult<DwFinding>>("/api/darkweb/findings", q),
  patchDwFinding: (id: number, status: FindingStatus) => patch<DwFinding>(`/api/darkweb/findings/${id}`, { status }),
  dwSummary: () => get<DwSummary>("/api/darkweb/summary"),
  dwScan: () => post<unknown>("/api/darkweb/scan"),

  notifyCatalog: () => get<NotifyMeta[] | ListResult<NotifyMeta>>("/api/notify/catalog").then(asList),
  channels: () => get<NotifyChannel[] | ListResult<NotifyChannel>>("/api/notify/channels").then(asList),
  createChannel: (body: NotifyCreate) => post<NotifyChannel>("/api/notify/channels", body),
  patchChannel: (id: number, body: Partial<NotifyCreate>) => patch<NotifyChannel>(`/api/notify/channels/${id}`, body),
  deleteChannel: (id: number) => del(`/api/notify/channels/${id}`),
  testChannel: (id: number) => post<TestResult>(`/api/notify/channels/${id}/test`),
};

export function errorText(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return "Something went wrong.";
}
