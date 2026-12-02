// «Инфраструктура → Оборудование и ВМ» и рабочие вкладки ИИ-агентов (services/infra, services/agentdesk).
import type { ApiClient } from "./client";
import type { AgentTask, Asset } from "./types";

const enc = encodeURIComponent;

export type ObjectCategory = "physical_server" | "hypervisor" | "vm" | "network_device" | "other";

/** Состояние связи объекта. */
export type ConnState =
  | "ok"
  | "network_error"
  | "auth_failed"
  | "permission_denied"
  | "host_key_mismatch"
  | "tls_error"
  | "error"
  | "via_hypervisor"
  | "not_configured"
  | "unknown";

export const CONN_STATES: ConnState[] = [
  "ok",
  "network_error",
  "auth_failed",
  "permission_denied",
  "host_key_mismatch",
  "tls_error",
  "error",
  "via_hypervisor",
  "not_configured",
  "unknown",
];

export interface ObjRef {
  id: string;
  name: string;
  state?: string;
}

export interface InfraObject {
  id: string;
  name: string;
  type: string;
  category: ObjectCategory;
  address?: string;
  sources: string[];
  state: ConnState | string;
  state_detail?: string;
  last_check_at?: string;
  last_success_at?: string;
  hypervisor?: ObjRef;
  vm_count?: number;
  power_state?: string;
  guest_access: boolean;
  classification_incomplete: boolean;
}

export interface AccessView {
  method: string;
  address?: string;
  port?: number;
  state?: string;
  last_success_at?: string;
}

export interface AgentLink {
  agent_id: string;
  name: string;
  href: string;
  can_task: boolean;
}

export interface InfraConnection {
  id: string;
  name: string;
  object_type: string;
  method: string;
  address: string;
  port?: number;
  profile_id: string;
  scope_id: string;
  host_key?: string;
  tls_server_name?: string;
  tls_fingerprint?: string;
  status: "pending" | "ok" | "error" | string;
  error_class?: string;
  error?: string;
  hint?: string;
  last_check_at?: string;
  last_success_at?: string;
  last_job_id?: string;
  asset_ids: string[];
  created_at: string;
}

export interface Collector {
  id: string;
  hostname: string;
  os: string;
  arch: string;
  version: string;
  ips: string[];
  asset_id: string;
  registered_at: string;
  last_seen_at: string;
  status: "online" | "stale" | string;
}

export interface EnrollToken {
  id: string;
  os: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  used_at?: string;
  collector_id?: string;
}

export interface ObjectDetail extends InfraObject {
  asset: Asset & { attributes?: Record<string, string>; access?: { method: string; address: string; port?: number }[] };
  access: AccessView[];
  hypervisor_access?: { hypervisor: ObjRef; access: AccessView[]; facts: Record<string, string>; available: string[] };
  guest_access_detail?: { configured: boolean; access: AccessView[]; required: string; suggested_address?: string };
  vms: InfraObject[];
  connections: InfraConnection[];
  agents: AgentLink[];
  collectors: Collector[];
}

export interface CatalogMethod {
  id: string;
  mode: "credentials" | "agent";
  available: boolean;
  default_port?: number;
  profile_kinds?: string[];
  requirements: string;
  verification: "emulator" | "integration" | "not_in_build" | string;
  reason?: string;
}

export interface CatalogField {
  name: string;
  secret: boolean;
  required: boolean;
  multiline?: boolean;
  /** Несекретное поле-список (например, протоколы SNMPv3): допустимые значения и значение по умолчанию. */
  options?: string[];
  default?: string;
}

export interface InfraCatalog {
  object_types: { id: string; methods: CatalogMethod[] }[];
  profile_kinds: { id: string; method: string; fields: CatalogField[]; available: boolean }[];
  secret_store: "vault" | "dev-memory" | "none" | string;
  collector_version: string;
}

export interface AccessProfile {
  id: string;
  name: string;
  kind: string;
  method: string;
  username?: string;
  secret_ref: string;
  execution: boolean;
  has_ca_cert: boolean;
  /** Несекретные параметры профиля (протоколы SNMPv3, имя контекста). */
  params?: Record<string, string>;
  created_by: string;
  created_at: string;
}

/** Секретные поля уходят только в теле POST /profiles и не сохраняются в состоянии UI после отправки. */
export type ProfileInput = Record<string, string | boolean> & { name: string; kind: string };

export interface ConnInput {
  name?: string;
  object_type: string;
  method: string;
  address: string;
  port?: number;
  profile_id: string;
  scope_id: string;
  host_key?: string;
  tls_server_name?: string;
  /** SHA-256 отпечаток сертификата, подтверждённый администратором (вместо CA). */
  tls_fingerprint?: string;
}

export interface DiscoveryFinding {
  key: string;
  change: "new" | "changed" | "missing" | "unchanged" | string;
  asset_id?: string;
  name: string;
  type: string;
  address?: string;
  method?: string;
  confidence: number;
  diff?: string[];
  needs_confirmation: boolean;
  requires_admin?: boolean;
  applied: boolean;
  merged_by?: string;
  hosted_on?: string;
  attributes?: Record<string, string>;
  classification_incomplete: boolean;
  warnings?: string[];
}

export interface DiscoverySummary {
  new: number;
  changed: number;
  missing: number;
  unchanged: number;
  pending_confirmation: number;
  applied: number;
}

/** Сертификат сервера, не прошедший проверку (подтверждение по отпечатку). */
export interface ServerCertificate {
  fingerprint: string;
  subject: string;
  issuer: string;
  not_before: string;
  not_after: string;
  dns_names?: string[];
  ip_addresses?: string[];
  self_signed: boolean;
  expired: boolean;
}

export interface TestResult {
  status: "ok" | "error" | "host_key_required" | "certificate_required";
  certificate?: ServerCertificate;
  pin_mismatch?: boolean;
  error_class?: string;
  error?: string;
  hint?: string;
  host_key?: string;
  fingerprint?: string;
  objects: number;
  findings: DiscoveryFinding[];
  summary: DiscoverySummary;
  duration_ms: number;
}

export interface DiscoveryJob {
  id: string;
  status: "queued" | "running" | "completed" | "failed" | string;
  results: { address: string; method: string; status: string; error?: string; error_class?: string; hint?: string; objects: number }[];
  findings: DiscoveryFinding[];
  summary: DiscoverySummary;
  error?: string;
}

export interface DiscoveryScope {
  id: string;
  name: string;
  ranges: string[];
  methods: string[];
  status: "draft" | "active" | "expired" | string;
  valid_until: string;
}

export interface WorkspaceObject {
  asset_id: string;
  name: string;
  type: string;
  category: ObjectCategory;
  address?: string;
  state: string;
  last_success_at?: string;
  operations: string[];
  runbooks: string[];
  unavailable: { name: string; reason: string }[];
  execution_blocked?: string[];
}

export interface AgentWorkspace {
  agent: { id: string; name: string; description: string; status: string; model_profile: string; allowed_tools: string[]; allowed_runbooks: string[] };
  access: { can_view: boolean; can_task: boolean; reason?: string };
  mode: string;
  objects: WorkspaceObject[];
  tools: { name: string; kind: string; description: string; requires?: string }[];
  runbooks: { id: string; title: string; risk: string; asset_types: string[]; requires: string; post_checks: string[]; approval: string }[];
  ai_enabled: boolean;
  selected?: WorkspaceObject;
}

/** Задача оркестратора с полями вкладок агентов. */
export interface DeskTask extends AgentTask {
  target_agent?: string | null;
  scope?: { asset_ids?: string[] };
  checks?: { agent?: string; tool?: string; asset_id?: string | null; status?: string; evidence_id?: string | null; reason?: string | null }[];
  hypotheses?: { cause: string; confidence: number; supporting?: unknown[]; agent?: string }[];
  result?: {
    status?: string;
    conclusion?: string;
    text?: string;
    /** report — сводка («покажи нагрузку»); change — запрос изменения («установи», «разверни»): итог — предложенный change; гипотезы только справочно */
    intent?: "diagnose" | "report" | "change" | string;
    hypotheses?: { cause: string; confidence: number; supporting?: { fact: string; evidence_id: string }[]; next_checks?: string[] }[];
    uncertainty_check?: string | null;
    proposed_changes?: string[];
    agents?: string[];
  } | null;
  reason?: string | null;
  agent_id?: string | null;
  children?: DeskTask[] | null;
}

export function infraEndpoints(c: ApiClient) {
  return {
    infraCatalog: () => c.get<InfraCatalog>("/api/v1/infra/catalog"),
    infraObjects: (f: { category?: string; state?: string; q?: string; all?: boolean } = {}) =>
      c.get<{ items: InfraObject[] }>("/api/v1/infra/objects", { category: f.category, state: f.state, q: f.q, all: f.all ? "true" : undefined }),
    infraObject: (id: string) => c.get<ObjectDetail>(`/api/v1/infra/objects/${enc(id)}`),
    checkObject: (id: string) => c.post<InfraObject>(`/api/v1/infra/objects/${enc(id)}/check`, {}),
    classifyObject: (id: string, body: { environment: string; criticality: string; data_class: string; owner: string }) =>
      c.request<InfraObject>("PUT", `/api/v1/infra/objects/${enc(id)}/classification`, { body }).then((r) => r.data),
    objectTasks: (id: string) => c.get<{ items: DeskTask[] }>(`/api/v1/assets/${enc(id)}/agent-tasks`),

    accessProfiles: () => c.get<{ items: AccessProfile[] }>("/api/v1/infra/profiles"),
    createProfile: (body: ProfileInput) => c.post<AccessProfile>("/api/v1/infra/profiles", body),

    infraConnections: () => c.get<{ items: InfraConnection[] }>("/api/v1/infra/connections"),
    infraConnection: (id: string) => c.get<InfraConnection>(`/api/v1/infra/connections/${enc(id)}`),
    testConnection: (body: ConnInput) => c.post<TestResult>("/api/v1/infra/connections/test", body),
    saveConnection: (body: ConnInput) => c.post<{ connection: InfraConnection; job: DiscoveryJob }>("/api/v1/infra/connections", body),
    updateConnection: (id: string, body: ConnInput) =>
      c.request<InfraConnection>("PUT", `/api/v1/infra/connections/${enc(id)}`, { body }).then((r) => r.data),
    rediscover: (id: string) => c.post<DiscoveryJob>(`/api/v1/infra/connections/${enc(id)}/discover`, {}),
    /** Удалить подключение (Tenant Admin): объекты остаются в реестре, учётка с них снимается. */
    deleteConnection: (id: string) => c.request<void>("DELETE", `/api/v1/infra/connections/${enc(id)}`).then(() => undefined),
    discoveryJob: (id: string) => c.get<DiscoveryJob>(`/api/v1/discovery/jobs/${enc(id)}`),
    activeScopes: () => c.get<{ items: DiscoveryScope[] }>("/api/v1/discovery/scopes"),

    collectors: () => c.get<{ items: Collector[]; tokens?: EnrollToken[]; version: string }>("/api/v1/infra/collectors"),
    createEnrollment: (os: "linux" | "windows", ttlMinutes = 60) =>
      c.post<{ token: string; token_info: EnrollToken; install: { os: string; package_available: boolean; steps: string[]; version: string } }>(
        "/api/v1/infra/collectors/enrollment-tokens",
        { os, ttl_minutes: ttlMinutes },
      ),

    agentWorkspace: (agentId: string, assetId?: string) =>
      c.get<AgentWorkspace>(`/api/v1/agents/${enc(agentId)}/workspace`, { asset_id: assetId || undefined }),
    agentDeskTasks: (agentId: string, assetId?: string) =>
      c.get<{ items: DeskTask[] }>(`/api/v1/agents/${enc(agentId)}/tasks`, { asset_id: assetId || undefined }),
    createDeskTask: (agentId: string, body: { asset_id?: string; objective: string }) =>
      c.post<{ task_id: string; status: string }>(`/api/v1/agents/${enc(agentId)}/tasks`, body),
  };
}

/** Проблемное состояние связи (фильтр «проблемы»). */
export function isProblemState(s: string | undefined): boolean {
  return ["network_error", "auth_failed", "permission_denied", "host_key_mismatch", "tls_error", "error"].includes(s || "");
}

/** Адрес из сети scope (IPv4 CIDR). */
export function ipInCidr(ip: string, cidr: string): boolean {
  const [net, bitsS] = cidr.split("/");
  const bits = Number(bitsS);
  const toN = (s: string | undefined): number | null => {
    const p = (s || "").split(".").map(Number);
    if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null;
    const [a, b, c, d] = p as [number, number, number, number];
    return ((a << 24) >>> 0) + (b << 16) + (c << 8) + d;
  };
  const a = toN(ip);
  const n = toN(net);
  if (a === null || n === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (a & mask) >>> 0 === (n & mask) >>> 0;
}

/** Задачи, ожидающие результата. */
export const ACTIVE_TASK_STATUSES = ["created", "queued", "running", "waiting_input", "waiting_approval", "blocked"];
