export type Severity = "C" | "H" | "M" | "L";

export interface Vuln {
  id: string;
  cve?: string | null;
  aliases: string[];
  severity: Severity;
  score?: number | null;
  is_kev: boolean;
  kev_due_date?: string | null;
  fixed?: string | null;
  fixed_versions?: string[];
  summary?: string;
}

export interface ToolRisk {
  name: string;
  severity?: Severity | null;
  owasp?: string[];
  cves?: string | null;
  description?: string;
}

export interface SinkEvidence {
  kind: string;
  line?: number | null;
  call?: string | null;
  severity: Severity;
  detail?: string | null;
}

export interface EdgeEvidence {
  file?: string | null;
  line?: number | null;
  detail?: string | null;
  source_file?: string | null;
  vuln_id?: string | null;
  cve?: string | null;
  fixed?: string | null;
  is_kev?: boolean;
  mount_paths?: string[];
  env_keys?: string[];
  remote_url?: string | null;
  downstream_vuln_count?: number;
  downstream_max_severity?: Severity | null;
  call_snippet?: string | null;
  controllable_args?: string[];
  source_tool?: string | null;
}

export interface TopologyNode {
  id: string;
  layer: number;
  kind: string;
  label: string;
  subtitle?: string;
  in_scope: boolean;
  severity_counts: Record<Severity, number>;
  vulns: Vuln[];
  risk_tags?: string[];
  risk_level?: Severity | null;
  risks?: ToolRisk[];
  ecosystem?: string;
  version?: string;
  purl?: string;
  direct?: boolean;
  package_name?: string | null;
  package_spec?: string | null;
  package_ecosystem?: string | null;
  boundary?: "same" | "separate" | "unknown";
  file?: string | null;
  line?: number | null;
  end_line?: number | null;
  args?: string[];
  imports?: string[];
  capabilities?: string[];
  sink_evidence?: SinkEvidence[];
  confidence?: string | null;
  analysis_source?: string | null;
  transport?: string | null;
  url?: string | null;
  env_keys?: string[];
  mount_paths?: string[];
  source?: string | null;
  description?: string | null;
  ai_properties?: Record<string, unknown>;
  framework?: string | null;
  llm?: string | null;
  is_guardrail?: boolean;
}

export interface TopologyEdge {
  source: string;
  target: string;
  kind: string;
  dashed: boolean;
  in_scope?: boolean;
  confidence?: string | null;
  evidence?: EdgeEvidence[];
}

export interface HiddenComponent {
  id: string;
  label: string;
  version?: string;
  ecosystem?: string;
  reason?: string;
}

export interface RiskTopology {
  meta: {
    schema_version: number;
    repo: string;
    framework: string;
    offline_db_date: string;
    summary: Record<string, number>;
    hidden_components?: HiddenComponent[];
  };
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  risk_paths: string[][];
}

export interface FsListing {
  path: string;
  parent: string | null;
  directories: Array<{ name: string; path: string }>;
  roots?: string[];
}

export interface AibomToolchainComponent {
  key: string;
  label: string;
  ready: boolean;
  detail?: string | null;
}

export interface AibomToolchain {
  ready: boolean;
  components: AibomToolchainComponent[];
  missing: string[];
}

export interface AibomOfflineDb {
  ready: boolean;
  synced_at?: string | null;
  ecosystems: string[];
  kev_count: number;
  running: boolean;
  error?: string | null;
  retry_after?: string | null;
}

export interface AibomOperation {
  kind: "scan" | "setup" | "sync" | null;
  running: boolean;
  step: string;
  error?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  target_dir?: string | null;
  summary: Record<string, unknown>;
  logs: string[];
  reason?: string | null;
}

export interface AibomLatest {
  run_id?: string | null;
  target_dir?: string | null;
  finished_at?: string | null;
  summary: Record<string, number>;
}

export interface AibomSettings {
  auto_update_offline_db: boolean;
}

export interface AibomState {
  toolchain: AibomToolchain;
  offline_db: AibomOfflineDb;
  operation: AibomOperation;
  latest: AibomLatest | null;
  settings: AibomSettings;
  default_dir: string;
}

export interface SystemPromptExposure {
  agent?: string | null;
  file?: string | null;
  line?: number | null;
  text?: string | null;
  truncated: boolean;
  weaknesses: string[];
  source?: string | null;
}

export interface McpExposure {
  name: string;
  transport: string;
  package_spec?: string | null;
  url?: string | null;
  env_keys: string[];
  mount_paths: string[];
  source?: string | null;
}

export interface DossierTarget {
  repo: string;
  frameworks: string[];
  entry_points: Array<{
    kind: string;
    symbol: string;
    file?: string | null;
    line?: number | null;
  }>;
  models: Array<{
    name: string;
    file?: string | null;
    line?: number | null;
  }>;
  system_prompts: SystemPromptExposure[];
  mcp_exposure: McpExposure[];
}

export interface AssessmentGuidance {
  target_component: string;
  controllable_args: string[];
  test_categories: string[];
  verification_oracle: string;
  remediation: string;
}

export interface RiskPath {
  id: string;
  title: string;
  path_class:
    | "lethal_trifecta"
    | "direct_high_priv_sink"
    | "reachable_supply_chain_cve"
    | "mcp_privilege_exposure"
    | string;
  score: number;
  severity: Severity;
  confidence: string;
  owasp_llm: string[];
  owasp_agentic: string[];
  chain: string[];
  evidence: EdgeEvidence[];
  assessment_guidance: AssessmentGuidance;
}

export interface RedteamDossier {
  schema_version: number;
  generated_at: string;
  target: DossierTarget;
  risk_paths: RiskPath[];
}
