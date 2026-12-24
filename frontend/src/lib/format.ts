import type {
  AgentRow,
  AttentionReason,
  Decision,
  ExecutionStatus,
  FreshnessNotice,
  FreshnessNoticeCode,
  HookState,
  ProtectionDisplay,
  ProtectionSummary,
  RiskLevel,
  RunState,
  Verification,
} from "../api/types";

export const RUN_STATE: Record<RunState, { label: string; tone: string }> = {
  RUNNING: { label: "运行中", tone: "success" },
  STOPPED: { label: "未运行", tone: "neutral" },
  REMOVED: { label: "已移除", tone: "warning" },
};

export function runStatusNote(row: Pick<AgentRow, "residual_config">): string {
  return row.residual_config ? "仅存残留配置" : "";
}

const DEPLOYMENT_LABEL: Record<string, string> = {
  PRODUCT_INSTALL: "本地有配置",
  COMPOSE_DEPLOYMENT: "编排已停",
  CONTAINER_DEPLOYMENT: "编排已停",
  SELF_BUILT_APPLICATION: "仅有源码",
};

/** Detail-only deployment shape; the list badge stays at 运行中/未运行. */
export function deploymentLabel(
  row: Pick<AgentRow, "agent_status" | "entity_kind">,
): string {
  if (row.agent_status === "CONFIGURED") {
    return DEPLOYMENT_LABEL[row.entity_kind] || "已就绪（未运行）";
  }
  if (row.agent_status === "INSTALLED") return "仅安装";
  if (row.agent_status === "RUNNING") return "运行中";
  return "—";
}

export const PROTECTION_DISPLAY: Record<ProtectionDisplay, { label: string; tone: string }> = {
  PROTECTED: { label: "已防护", tone: "success" },
  CONFIGURED: { label: "已接入", tone: "info" },
  UNPROTECTED: { label: "未防护", tone: "danger" },
  MONITOR_ONLY: { label: "仅监测", tone: "neutral" },
};

export function protectionHint(
  row: Pick<AgentRow, "protection">,
): string {
  const protection = row.protection;
  if (protection.display === "MONITOR_ONLY") {
    return "不支持前置拦截，仅做发现与审计";
  }
  if (protection.display === "PROTECTED") return "Hook 阻断已实证生效";
  if (protection.display === "CONFIGURED") {
    return protection.hook_state === "HOOK_OBSERVED"
      ? "Hook 已接入，仅见放行"
      : "Hook 已接入，尚未触发";
  }
  if (protection.substate === "PARTIAL" || protection.substate === "CONFLICT") {
    return "Hook 配置异常，未形成有效防护";
  }
  if (protection.substate === "NOT_CONFIGURED") return "支持 Hook，但未接入";
  return "尚无 Hook 状态证据";
}

export const FRESHNESS_LABEL: Record<Verification, { label: string; tone: string }> = {
  VERIFIED: { label: "本轮已扫全", tone: "success" },
  PARTIAL: { label: "本轮扫不全", tone: "warning" },
  FAILED: { label: "本轮扫描失败", tone: "danger" },
  NOT_CHECKED: { label: "本轮未扫描", tone: "neutral" },
  STALE: { label: "沿用上次结果", tone: "neutral" },
};

export const FRESHNESS_NOTICE_TEXT: Record<FreshnessNoticeCode, string> = {
  not_projected: "尚无扫描结果",
  stale_snapshot: "沿用上次扫描结果",
  stale_result: "沿用上次扫描结果",
  partial_scan: "本轮扫描覆盖不完整",
  not_scanned: "本轮未扫描该资产",
  scan_failed: "本轮扫描失败",
};

export function freshnessNoticeText(notice: FreshnessNotice): string {
  const base = FRESHNESS_NOTICE_TEXT[notice.code] || "";
  if (notice.age_seconds == null) return base;
  return `${base}（${relativeAge(notice.age_seconds)}前）`;
}

export const ATTENTION_REASON: Record<AttentionReason, string> = {
  watch: "需关注",
  evidence_conflict: "证据冲突",
  identity_conflict: "身份冲突",
  hook_attach_fault: "配置异常",
};

export const HOOK_STATE: Record<HookState, { label: string; tone: string }> = {
  NOT_CONFIGURED: { label: "未接入", tone: "neutral" },
  PARTIAL: { label: "配置异常", tone: "danger" },
  CONFLICT: { label: "配置冲突", tone: "danger" },
  CONFIGURED: { label: "已接入（未触发）", tone: "info" },
  HOOK_OBSERVED: { label: "已接入（仅见放行）", tone: "info" },
  ENFORCEMENT_VERIFIED: { label: "已防护", tone: "success" },
  UNKNOWN: { label: "未探测", tone: "neutral" },
};

export const RISK: Record<RiskLevel, { label: string; tone: string }> = {
  low: { label: "低", tone: "neutral" },
  medium: { label: "中", tone: "info" },
  high: { label: "高", tone: "warning" },
  critical: { label: "严重", tone: "danger" },
};

export const DECISION: Record<Decision, { label: string; tone: string }> = {
  allow: { label: "放行", tone: "success" },
  ask: { label: "需确认", tone: "warning" },
  deny: { label: "已阻断", tone: "danger" },
  audit: { label: "仅审计", tone: "info" },
  error: { label: "决策失败", tone: "danger" },
};

export const EXECUTION: Record<ExecutionStatus, { label: string; tone: string }> = {
  pending: { label: "待执行", tone: "neutral" },
  allowed: { label: "已放行（结果未回传）", tone: "neutral" },
  blocked_by_hook: { label: "被 Hook 阻断", tone: "danger" },
  succeeded: { label: "执行成功", tone: "success" },
  failed: { label: "执行失败", tone: "danger" },
  unknown: { label: "暂无数据", tone: "neutral" },
};

export const INSTANCE_STATUS: Record<string, { label: string; tone: string }> = {
  running: { label: "活跃", tone: "success" },
  stopped: { label: "已停止", tone: "neutral" },
  unverified: { label: "历史记录", tone: "neutral" },
};

export const MCP_RUN_STATUS: Record<string, { label: string; tone: string }> = {
  correlated: { label: "已关联", tone: "success" },
  running_unlinked: { label: "运行未关联", tone: "warning" },
  ambiguous: { label: "多实例", tone: "warning" },
  not_running: { label: "未运行", tone: "neutral" },
  unknown: { label: "未探测", tone: "neutral" },
};

export const MCP_PROBE_STATUS: Record<string, { label: string; tone: string }> = {
  verified: { label: "协议连通", tone: "success" },
  unauthorized: { label: "鉴权失败", tone: "danger" },
  not_mcp: { label: "非 MCP", tone: "neutral" },
  timeout: { label: "超时", tone: "warning" },
  error: { label: "探测失败", tone: "danger" },
  skipped: { label: "未探测", tone: "neutral" },
  unknown: { label: "未探测", tone: "neutral" },
};

export const ALERT_STATUS: Record<string, { label: string; tone: string }> = {
  open: { label: "未处理", tone: "warning" },
  acknowledged: { label: "已受理", tone: "info" },
  resolved: { label: "已解决", tone: "success" },
};

export const CHANNEL_STATE: Record<string, { label: string; tone: string }> = {
  RUNNING: { label: "运行中", tone: "success" },
  STARTING: { label: "启动中", tone: "info" },
  STANDBY: { label: "备用", tone: "info" },
  STOPPED: { label: "未运行", tone: "neutral" },
  UNAVAILABLE: { label: "不可用", tone: "neutral" },
  DOWN: { label: "异常", tone: "danger" },
  UNKNOWN: { label: "未探测", tone: "neutral" },
};

export const HEALTH_STATE: Record<string, { label: string; tone: string }> = {
  OK: { label: "采集正常", tone: "success" },
  DEGRADED: { label: "部分通道异常", tone: "warning" },
  NOT_RUNNING: { label: "未开启采集", tone: "neutral" },
  UNKNOWN: { label: "暂无数据", tone: "neutral" },
};

export const ENTITY_KIND: Record<string, string> = {
  PRODUCT_INSTALL: "产品安装",
  SELF_BUILT_APPLICATION: "自建应用",
  COMPOSE_DEPLOYMENT: "Compose 部署",
  CONTAINER_DEPLOYMENT: "容器部署",
  SERVICE: "服务",
  ENVIRONMENT: "环境",
  UNKNOWN: "其他",
};

export const MECHANISM_LABEL: Record<string, string> = {
  native_tool: "原生工具",
  terminal_cmd: "终端命令",
  script_exec: "脚本执行",
  mcp_tool: "MCP 工具",
  direct_proc: "进程直连",
  unknown: "其他方式",
};

export const DOMAIN_LABEL: Record<string, string> = {
  file: "文件",
  database: "数据库",
  system: "系统",
  network: "网络",
  other: "其他",
};

export const RESOURCE_KIND_LABEL: Record<string, string> = {
  source_code: "源码",
  config: "配置",
  credential: "凭据",
  temp: "临时文件",
  general_file: "文件",
  db_file: "数据库文件",
  db_cli: "数据库客户端",
  db_network: "数据库连接",
  db_mcp: "数据库 MCP",
  package_mgr: "包管理",
  service_ctl: "服务控制",
  privilege: "权限",
  persistence: "持久化",
  process_ctl: "进程控制",
  env_config: "环境配置",
  llm_api: "LLM 服务",
  external_upload: "外发",
  external_download: "下载",
  general_net: "网络连接",
  other: "其他",
};

export const ACTION_LABEL: Record<string, string> = {
  read: "读取",
  write: "写入",
  delete: "删除",
  exec: "执行",
  connect: "连接",
  install: "安装",
  control: "控制",
  access: "访问",
  unknown: "操作",
};

export const COVERAGE_LABEL: Record<string, string> = {
  hook_only: "仅工具入口",
  kernel_observed: "含系统观测",
  mixed: "含系统观测",
  unknown: "其他观测",
};

export const LINK_CONFIDENCE_LABEL: Record<string, string> = {
  trigger_linked: "已关联触发",
  trigger_only: "仅工具入口",
  process_tree: "进程树",
  single: "单事件",
};

export const CHAIN_ROLE_LABEL: Record<string, string> = {
  trigger: "触发",
  carrier: "载体",
  effect: "影响",
};

export const SOURCE_LABEL: Record<string, string> = {
  native_hook: "Agent Hook",
  sysmon: "Sysmon",
  auditd: "auditd",
  tetragon: "eBPF",
  poll: "进程采样",
  netmon: "网络调用",
  scan: "扫描",
  discovery: "资产扫描",
  legacy_discovery: "历史扫描",
  mcp: "MCP 扫描",
  runtime_trace: "运行轨迹",
  protocol_trace: "协议轨迹",
};

export const PREDICATE_LABEL: Record<string, string> = {
  running: "运行",
  service_running: "服务运行",
  configured: "已配置",
  installed: "已安装",
  product_identity: "产品身份",
  component_identity: "组件身份",
  component_presence: "组件存在",
  component_installed: "组件安装",
  component_configured: "组件配置",
  component_running: "组件运行",
  compose_membership: "Compose 归属",
  container_presence: "容器存在",
  entity_presence: "资产存在",
  agent_capability: "Agent 能力",
  hook_configured: "Hook 配置",
  framework_installed: "框架安装",
  framework_execution: "框架执行",
  process_correlated: "MCP 进程关联",
  protocol_verified: "MCP 协议验证",
  protocol_tool_call: "协议工具调用",
};

/** Evidence classes are categories, never a score (contract C8). */
export const EVIDENCE_CLASS_LABEL: Record<string, { label: string; hint: string }> = {
  E1: { label: "声明线索", hint: "依赖声明或名称匹配，不能单独证明安装或运行" },
  E2: { label: "静态确认", hint: "磁盘安装、配置项、可执行文件等可核验事实" },
  E3: { label: "身份拓扑", hint: "进程、端口或容器归属已被证明" },
  E4: { label: "系统操作", hint: "Sysmon / eBPF / Hook bridge 观察到的操作事实" },
  E5: { label: "精确调用", hint: "可信工具、框架或协议调用被实际观察" },
};

export const VERIFICATION_METHOD_LABEL: Record<string, string> = {
  scan_rule: "规则匹配",
  package_metadata: "安装包元数据",
  config_probe: "配置探测",
  process_evidence: "进程取证",
  capability_rule: "能力规则",
  static_reconfirm: "静态复核",
  hook_config: "Hook 配置",
  hook_observed: "Hook 观测",
  mcp_config: "MCP 配置",
  mcp_protocol_probe: "MCP 协议探测",
  execution_evidence: "执行实证",
  service_endpoint: "服务端点",
  process_correlation: "进程关联",
  scan_listen_port: "监听端口扫描",
  verified_session: "会话验证",
  runtime_trace: "运行时跟踪",
  protocol_trace: "协议跟踪",
};

export const CAPABILITY_LABEL: Record<string, string> = {
  AGENT_CAPABLE: "具备 Agent 能力",
  AI_RELATED: "AI 相关资产",
  AGENT_EXECUTION_OBSERVED: "已观测到 Agent 执行",
};

export const ASSET_TYPE_LABEL: Record<string, string> = {
  AGENT_CLIENT: "Agent 客户端",
  AGENT_RUNTIME: "Agent 运行时",
  AGENT_SERVICE: "Agent 服务",
  AGENT_PLATFORM: "Agent 平台",
  MCP_SERVER: "MCP 服务",
  LLM_SERVICE: "模型服务",
  AI_APPLICATION: "AI 应用",
  UNKNOWN: "其他",
};

/** Coverage has five states; DISABLED means the scope is configured off. */
export const COVERAGE_STATUS: Record<string, { label: string; tone: string }> = {
  COMPLETE: { label: "完整", tone: "success" },
  PARTIAL: { label: "部分覆盖", tone: "warning" },
  FAILED: { label: "失败", tone: "danger" },
  NOT_RUN: { label: "未运行", tone: "neutral" },
  DISABLED: { label: "未启用", tone: "neutral" },
};

export const VERSION_SOURCE_LABEL: Record<string, string> = {
  "installer-metadata": "安装器元数据",
  "package-metadata": "包元数据",
  unknown: "未识别",
};

export const COVERAGE_SCOPE_LABEL: Record<string, string> = {
  host_process_enumeration: "主机进程枚举",
  product_rule: "产品规则范围",
  project_candidate_universe: "项目候选范围",
  container_deep_scan: "容器深扫",
  docker_engine_enumeration: "Docker 引擎枚举",
  mcp_config_enumeration: "MCP 配置枚举",
  mcp_config_file: "MCP 配置文件",
  mcp_endpoint_probing: "MCP 端点探测",
  mcp_endpoint_probe: "MCP 端点",
};

export function text(value: unknown, fallback = "—"): string {
  if (value === null || value === undefined || value === "") return fallback;
  return String(value);
}

export function number(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return new Intl.NumberFormat("zh-CN").format(value);
}

export function percent(value: number, total: number): string {
  if (!total) return "—";
  return `${Math.round((value / total) * 100)}%`;
}

function pad2(value: number): string {
  return String(value).padStart(2, "0");
}

export function relativeAge(seconds: number): string {
  if (seconds < 60) return `${Math.max(1, Math.round(seconds))} 秒`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} 分钟`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} 小时`;
  return `${Math.round(seconds / 86400)} 天`;
}

/** Every timestamp shown in the console carries the full calendar date. */
export function time(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return (
    `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ` +
    `${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`
  );
}

/** Compact axis label: full date and year, seconds omitted to avoid clutter. */
export function axisTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return (
    `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ` +
    `${pad2(date.getHours())}:${pad2(date.getMinutes())}`
  );
}

export function shortId(value: string | null | undefined, length = 12): string {
  if (!value) return "—";
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

/** Collapse the user's home prefix so evidence paths stay readable. */
export function shortPath(value: string | null | undefined): string {
  if (!value) return "—";
  const collapsed = value
    .replace(/^[A-Za-z]:\\Users\\[^\\]+/i, "~")
    .replace(/^\/Users\/[^/]+/, "~")
    .replace(/^\/home\/[^/]+/, "~");
  return collapsed.replace(/\\/g, "/");
}

export function evidenceClassLabel(value: string | null | undefined): string {
  return EVIDENCE_CLASS_LABEL[value || ""]?.label || text(value);
}

export function verificationMethodLabel(value: string | null | undefined): string {
  if (!value) return "—";
  return VERIFICATION_METHOD_LABEL[value] || SOURCE_LABEL[value] || value;
}

export function coverageStatusLabel(value: string | null | undefined): string {
  return COVERAGE_STATUS[value || ""]?.label || text(value);
}

export function scopeLabel(scopeType: string, scopeKey: string): string {
  if (scopeType === "product_rule") {
    return `${scopeKey} 产品规则`;
  }
  return COVERAGE_SCOPE_LABEL[scopeType] || scopeType;
}

export function toneForRisk(value: string | null | undefined): string {
  return (RISK[value as RiskLevel] || RISK.medium).tone;
}

export function labelForRisk(value: string | null | undefined): string {
  return (RISK[value as RiskLevel] || RISK.medium).label;
}