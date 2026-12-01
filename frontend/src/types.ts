/** API types. Field names are the backend's (snake_case = DB columns). */
export type IocType = "ip" | "cidr" | "domain" | "url";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type IocStatus = "active" | "expired" | "allowlisted" | "false_positive" | "revoked";
export type JobStatus = "never" | "ok" | "error" | "running" | "queued";
export type Reliability = "A" | "B" | "C" | "D" | "E";

export interface ListResult<T> {
  items: T[];
  total: number;
}

export interface Me {
  id?: number;
  username: string;
  role: "admin" | "analyst";
}

export interface SetupStatus {
  needs_setup: boolean;
}

export interface FieldSpec {
  name: string;
  label: string;
  type: "text" | "number" | "select" | "bool" | "password" | "textarea";
  default?: unknown;
  options?: (string | { value: string; label: string })[];
  help?: string;
  required?: boolean;
  placeholder?: string;
  multiline?: boolean;
}

export interface ConnectorMeta {
  kind: string;
  name: string;
  category: "feed" | "enrichment" | "darkweb";
  description: string;
  homepage: string;
  requires_key: boolean;
  deprecated?: boolean;
  key_optional: boolean;
  key_help?: string | null;
  ioc_types: string[];
  default_schedule_minutes: number;
  default_reliability: Reliability;
  fields: FieldSpec[];
}

export interface Connector {
  id: number;
  kind: string;
  name: string;
  enabled: boolean;
  config: Record<string, unknown>;
  has_secret: boolean;
  schedule_minutes: number;
  reliability: Reliability;
  last_run_at: string | null;
  last_success_at: string | null;
  last_status: JobStatus;
  last_error: string | null;
  last_count: number;
  created_at: string;
  ioc_count?: number;
  meta?: ConnectorMeta | null;
}

export interface ConnectorCreate {
  kind: string;
  name: string;
  enabled?: boolean;
  config?: Record<string, unknown>;
  secret?: string | null;
  schedule_minutes?: number;
  reliability?: Reliability;
}

export type ConnectorPatch = Partial<Omit<ConnectorCreate, "kind">>;

export interface OutputMeta {
  kind: string;
  name: string;
  description: string;
  requires_secret: boolean;
  secret_label?: string | null;
  fields: FieldSpec[];
}

export interface Output {
  id: number;
  kind: string;
  name: string;
  enabled: boolean;
  config: Record<string, unknown>;
  has_secret: boolean;
  min_severity: Severity;
  schedule_minutes: number;
  last_sync_at: string | null;
  last_status: JobStatus;
  last_error: string | null;
  last_count: number;
  created_at: string;
  meta?: OutputMeta | null;
}

export interface OutputCreate {
  kind: string;
  name: string;
  enabled?: boolean;
  config?: Record<string, unknown>;
  secret?: string | null;
  min_severity?: Severity;
  schedule_minutes?: number;
}

export type OutputPatch = Partial<Omit<OutputCreate, "kind">>;

export interface TestResult {
  ok: boolean;
  message: string;
}

export interface KibanaStep {
  step: string;
  ok: boolean;
  message: string;
}

export interface KibanaSetupResult {
  ok: boolean;
  steps: KibanaStep[];
  kibana_version?: string | null;
}

export interface ScoreSource {
  connector: string;
  connector_id?: number;
  weight: number;
  confidence: number;
  recency: number;
  evidence: number;
}

export interface ScoreBreakdown {
  sources?: ScoreSource[];
  base?: number;
  corroboration?: number;
  category?: number;
  score?: number;
  severity?: string;
}

export interface Ioc {
  id: number;
  type: IocType;
  value: string;
  first_seen: string;
  last_seen: string;
  score: number;
  severity: Severity;
  status: IocStatus;
  source_count: number;
  categories: string[];
  tags: string[];
  computed_severity?: Severity;
  severity_override?: Severity | null;
  note?: string | null;
  expires_at: string | null;
  status_changed_at?: string;
  updated_at: string;
  created_at?: string;
  sources?: string[];
}

export interface Sighting {
  id?: number;
  connector_id: number;
  connector_name?: string;
  connector_kind?: string;
  first_seen: string;
  last_seen: string;
  confidence: number;
  categories: string[];
  ref: string | null;
  raw?: Record<string, unknown> | null;
}

export interface IocDetail extends Ioc {
  score_breakdown: ScoreBreakdown;
  sightings: Sighting[];
}

export interface IocPatch {
  severity_override?: Severity | null;
  status?: "false_positive" | "revoked" | "active";
  note?: string | null;
}

export interface IocQuery {
  q?: string;
  type?: string;
  severity?: string;
  status?: string;
  source?: string;
  category?: string;
  min_sources?: string;
  new_hours?: string;
  page?: number;
  page_size?: number;
  sort?: string;
}

export interface AllowEntry {
  id: number;
  type: IocType;
  value: string;
  reason: string | null;
  created_by: string | null;
  created_at: string;
  expires_at: string | null;
}

export interface AllowCreate {
  type: IocType;
  value: string;
  reason: string;
  expires_at?: string | null;
}

export interface EdlToken {
  id: number;
  name: string;
  created_at: string;
  last_used_at: string | null;
  token?: string;
}

export interface Run {
  id: number;
  job: "connector" | "output" | "maintenance" | "darkweb";
  ref_id: number | null;
  ref_name?: string | null;
  started_at: string;
  finished_at: string | null;
  status: "queued" | "running" | "ok" | "error";
  stats: Record<string, unknown>;
  error: string | null;
}

export interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string | null;
  detail: Record<string, unknown>;
}

export interface User {
  id: number;
  username: string;
  role: "admin" | "analyst";
  created_at: string;
  last_login_at: string | null;
}

export interface Settings {
  severity_thresholds: Record<"critical" | "high" | "medium" | "low", number>;
  reliability_weights: Record<Reliability, number>;
  half_life_days: Record<IocType, number>;
  ttl_days: Record<IocType, number>;
  category_bonus: Record<string, number>;
  corroboration_per_source: number;
  corroboration_max: number;
  expire_below_score: number;
  retention_days: number;
  runs_retention_days: number;
  org_allowlist_note: string;
  darkweb_scan_hours: number;
  [key: string]: unknown;
}

export interface HealthRow {
  id: number;
  kind: string;
  name: string;
  enabled: boolean;
  last_status: JobStatus;
  last_run_at?: string | null;
  last_sync_at?: string | null;
  last_error: string | null;
  last_count: number;
  ioc_count?: number;
  category?: string;
}

export interface SeriesPoint {
  day?: string;
  date?: string;
  new: number;
  removed?: number;
}

export interface Dashboard {
  totals?: {
    total?: number;
    active?: number;
    by_severity?: Record<string, number>;
    by_type?: Record<string, number>;
    by_status?: Record<string, number>;
    multi_source?: number;
  };
  by_severity?: Record<string, number>;
  by_type?: Record<string, number>;
  by_status?: Record<string, number>;
  active?: number;
  multi_source?: number;
  new_24h?: number;
  expired_24h?: number;
  removed_24h?: number;
  sources?: HealthRow[];
  outputs?: HealthRow[];
  top_categories?: { category: string; count: number }[] | Record<string, number>;
  categories?: { name: string; count: number }[];
  darkweb?: { new_findings?: number; assets?: number };
  series?: SeriesPoint[];
  ingest_series?: SeriesPoint[];
}

export type EnrichResult = Record<string, unknown>;

export interface DwAsset {
  id: number;
  kind: "domain" | "email" | "keyword" | "brand" | "ip";
  value: string;
  enabled: boolean;
  created_at: string;
}

export type FindingStatus = "new" | "acknowledged" | "resolved" | "false_positive";

export interface DwFinding {
  id: number;
  asset_id: number | null;
  asset_value?: string | null;
  source: string;
  title: string;
  url: string | null;
  severity: Severity;
  asset_kind?: string | null;
  fingerprint?: string;
  data: Record<string, unknown>;
  status: FindingStatus;
  first_seen: string;
  last_seen: string;
  notified_at: string | null;
}

export interface DwSummary {
  assets?: number;
  findings_total?: number;
  open?: number;
  new?: number;
  by_severity?: Record<string, number>;
  by_status?: Record<string, number>;
  by_source?: { source: string; count: number }[];
  findings_by_status?: Record<string, number>;
  findings_by_severity?: Record<string, number>;
  last_scan?: { started_at: string; finished_at: string | null; status: string; error: string | null } | null;
  latest?: DwFinding[];
}

export interface NotifyMeta {
  kind: string;
  name: string;
  description?: string;
  help?: string;
  requires_secret?: boolean;
  secret_required?: boolean;
  secret_label?: string | null;
  fields: FieldSpec[];
  events?: string[];
}

export interface NotifyChannel {
  id: number;
  kind: string;
  name: string;
  enabled: boolean;
  config: Record<string, unknown>;
  has_secret: boolean;
  min_severity: Severity;
  events: string[];
  created_at: string;
  meta?: NotifyMeta | null;
}

export interface NotifyCreate {
  kind: string;
  name: string;
  enabled?: boolean;
  config?: Record<string, unknown>;
  secret?: string | null;
  min_severity?: Severity;
  events?: string[];
}
