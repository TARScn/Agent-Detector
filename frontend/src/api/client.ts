import type {
  AgentDetail,
  AgentRow,
  AlertView,
  BehaviorChainDetail,
  BehaviorChainList,
  BehaviorProfile,
  CapabilitiesView,
  ClaimsResponse,
  EventView,
  HookPlanResponse,
  HooksResponse,
  McpResponse,
  OverviewView,
  PolicyConditions,
  PolicyView,
  RelationsResponse,
  ScanResult,
  ScanStatus,
  SystemView,
  TelemetryView,
  TimeseriesView,
} from "./types";

const BASE = "/api/v1";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function query(params: object = {}): string {
  const search = new URLSearchParams();
  Object.entries(params as Record<string, unknown>).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") {
      search.set(key, String(value));
    }
  });
  const text = search.toString();
  return text ? `?${text}` : "";
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(BASE + path, {
    ...init,
    headers: {
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...(init.headers || {}),
    },
  });
  const text = await response.text();
  let payload: unknown = null;
  try {
    payload = text ? JSON.parse(text) : null;
  } catch {
    payload = { detail: text };
  }
  if (!response.ok) {
    const detail =
      payload && typeof payload === "object" && "detail" in payload
        ? (payload as { detail: unknown }).detail
        : null;
    const message =
      typeof detail === "string"
        ? detail
        : detail
          ? JSON.stringify(detail)
          : `HTTP ${response.status}`;
    throw new ApiError(message, response.status);
  }
  return payload as T;
}

export interface AgentFilters {
  q?: string;
  agent_type?: string;
  agent_status?: string;
  protection?: string;
  alias_status?: string;
  origin?: string;
  lifecycle?: string;
  verification?: string;
  needs_verification?: boolean;
  bucket?: string;
  run_status?: string;
  protection_status?: string;
  freshness_not_verified?: boolean;
  include_removed?: boolean;
  limit?: number;
  offset?: number;
}

export interface BehaviorChainFilters {
  window?: string;
  mechanism?: string;
  domain?: string;
  kind?: string;
  limit?: number;
  cursor?: string;
}

export interface EventFilters {
  source?: string;
  risk_level?: string;
  decision?: string;
  execution_status?: string;
  agent_label?: string;
  entity_id?: string;
  limit?: number;
  offset?: number;
  before_id?: number;
  after_id?: number;
}

export interface EventsResponse {
  items: EventView[];
  total: number;
  total_matches: number | null;
  offset: number;
  next_before_id: number | null;
  next_after_id: number | null;
}

export interface RetentionPolicy {
  retention_days: number;
  default_days: number;
  sources: Record<string, number>;
  source_defaults: Record<string, number>;
}

export interface MaintenanceResult {
  skipped?: string;
  rollup?: { hours?: number; days?: number };
  behavior_events?: { removed?: number } | string;
  ledger?: { observations?: number; claim_evidence?: number; claims?: number };
  space?: { size_bytes?: number; vacuum?: string };
  [key: string]: unknown;
}

export interface RetentionUpdateResult {
  retention_days: number;
  sources: Record<string, number>;
  purged: number;
  rolled_up: number;
  maintenance: MaintenanceResult;
}

export type SettingKind = "int" | "float" | "choice";

/** One runtime setting: effective value, factory default and its bounds. */
export interface RuntimeSetting {
  key: string;
  kind: SettingKind;
  value: string | number;
  default: string | number;
  overridden: boolean;
  minimum: number | null;
  maximum: number | null;
  choices: string[] | null;
}

export interface RuntimeSettingsView {
  items: RuntimeSetting[];
}

export interface RuntimeSettingsUpdateResult extends RuntimeSettingsView {
  maintenance?: MaintenanceResult;
}

export const api = {
  overview: () => request<OverviewView>("/overview"),
  timeseries: (window = "24h", bucket = "hour") =>
    request<TimeseriesView>(`/events/timeseries${query({ window, bucket })}`),

  agents: (filters: AgentFilters = {}) =>
    request<{
      items: AgentRow[];
      total: number;
      limit: number;
      offset: number;
      run_counts: { all: number; running: number; stopped: number; removed: number };
    }>(`/agents${query(filters)}`),
  agent: (entityId: string) =>
    request<AgentDetail>(`/agents/${encodeURIComponent(entityId)}`),
  archiveAgent: (entityId: string) =>
    request<{ entity_id: string; lifecycle: string }>(
      `/agents/${encodeURIComponent(entityId)}/archive`,
      { method: "POST" },
    ),
  deleteAgent: (entityId: string) =>
    request<{ entity_id: string; deleted: boolean }>(
      `/agents/${encodeURIComponent(entityId)}`,
      { method: "DELETE" },
    ),
  agentClaims: (
    entityId: string,
    includeObservations = true,
    limit = 20,
  ) =>
    request<ClaimsResponse>(
      `/agents/${encodeURIComponent(entityId)}/claims${query({
        include_observations: includeObservations,
        limit,
      })}`,
    ),
  agentRelations: (entityId: string) =>
    request<RelationsResponse>(`/agents/${encodeURIComponent(entityId)}/relations`),
  agentMcp: (entityId: string) =>
    request<McpResponse>(`/agents/${encodeURIComponent(entityId)}/mcp`),
  behaviorProfile: (entityId: string, window = "7d") =>
    request<BehaviorProfile>(
      `/agents/${encodeURIComponent(entityId)}/behavior-profile${query({ window })}`,
    ),
  behaviorChains: (entityId: string, filters: BehaviorChainFilters = {}) =>
    request<BehaviorChainList>(
      `/agents/${encodeURIComponent(entityId)}/behavior-chains${query(filters)}`,
    ),
  behaviorChainDetail: (chainId: string) =>
    request<BehaviorChainDetail>(
      `/behavior-chains/${encodeURIComponent(chainId)}`,
    ),

  events: (filters: EventFilters = {}) =>
    request<EventsResponse>(`/events${query(filters)}`),
  event: (eventId: number) => request<EventView>(`/events/${eventId}`),

  retention: () => request<RetentionPolicy>("/settings/retention"),
  updateRetention: (payload: {
    retention_days?: number;
    sources?: Record<string, number>;
  }) =>
    request<RetentionUpdateResult>("/settings/retention", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  runMaintenance: () =>
    request<MaintenanceResult>("/settings/maintenance", { method: "POST" }),
  settings: () => request<RuntimeSettingsView>("/settings"),
  updateSettings: (values: Record<string, string | number>) =>
    request<RuntimeSettingsUpdateResult>("/settings", {
      method: "PUT",
      body: JSON.stringify({ values }),
    }),

  alerts: (params: {
    status?: string;
    risk_level?: string;
    limit?: number;
    offset?: number;
  } = {}) =>
    request<{ items: AlertView[]; total: number; stats: Record<string, unknown> }>(
      `/alerts${query(params)}`,
    ),
  alert: (alertId: number) => request<AlertView>(`/alerts/${alertId}`),
  updateAlert: (alertId: number, status: string) =>
    request<AlertView>(`/alerts/${alertId}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),

  policies: () =>
    request<{
      items: PolicyView[];
      total: number;
      decision_engine: string;
      failure_mode: string;
      status: Record<string, unknown>;
    }>("/policies"),
  updatePolicy: (
    policyId: string,
    patch: { enabled?: boolean; decision?: string; conditions?: PolicyConditions },
  ) =>
    request<PolicyView>(`/policies/${encodeURIComponent(policyId)}`, {
      method: "PUT",
      body: JSON.stringify(patch),
    }),
  reloadPolicies: () =>
    request<{ status: Record<string, unknown> }>("/policies/reload", { method: "POST" }),

  telemetry: () => request<TelemetryView>("/telemetry/status"),
  monitorControl: (action: "start" | "stop") =>
    request<Record<string, unknown>>(`/telemetry/monitor/${action}`, {
      method: "POST",
      body: JSON.stringify({}),
    }),
  behaviorControl: (action: "start" | "stop", mode?: string) =>
    request<Record<string, unknown>>(`/telemetry/behavior/${action}`, {
      method: "POST",
      body: JSON.stringify(mode ? { mode } : {}),
    }),
  hooks: () => request<HooksResponse>("/hooks"),
  hookPlan: (agentType: string, body: Record<string, unknown> = {}) =>
    request<HookPlanResponse>(`/hooks/${encodeURIComponent(agentType)}/plan`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  hookInstall: (agentType: string, apply: boolean, body: Record<string, unknown> = {}) =>
    request<HookPlanResponse>(`/hooks/${encodeURIComponent(agentType)}/install`, {
      method: "POST",
      body: JSON.stringify({ ...body, apply }),
    }),
  hookUninstall: (agentType: string, apply: boolean) =>
    request<HookPlanResponse>(`/hooks/${encodeURIComponent(agentType)}/uninstall`, {
      method: "POST",
      body: JSON.stringify({ apply }),
    }),

  system: () => request<SystemView>("/system"),
  capabilities: () => request<CapabilitiesView>("/capabilities"),
  scan: (active = false, docker = true) =>
    request<ScanResult>("/discovery/scan", {
      method: "POST",
      body: JSON.stringify({ active, docker }),
    }),
  scanStatus: () => request<ScanStatus>("/discovery/scan/status"),
};