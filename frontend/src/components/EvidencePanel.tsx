import { useState } from "react";
import { ChevronDownIcon } from "tdesign-icons-react";
import type {
  AgentDetail,
  ClaimView,
  ClaimsResponse,
  CoverageScopeView,
  CoverageView,
  ObservationView,
} from "../api/types";
import { EmptyState, KeyValue, SectionCard, Tag } from "./ui";
import {
  AGENT_STATUS,
  ASSET_TYPE_LABEL,
  CAPABILITY_LABEL,
  COVERAGE_STATUS,
  EVIDENCE_CLASS_LABEL,
  PREDICATE_LABEL,
  PRESENCE,
  SOURCE_LABEL,
  VERIFICATION,
  VERSION_SOURCE_LABEL,
  evidenceClassLabel,
  scopeLabel,
  shortId,
  shortPath,
  text,
  time,
  verificationMethodLabel,
} from "../lib/format";

type FactState = "positive" | "negative" | "neutral";

type ScopeCheck = NonNullable<AgentDetail["status_basis"]["scope_checks"]>[number];

interface FactRow {
  key: string;
  label: string;
  value: string;
  hint?: string;
  observedAt?: string | null;
  classLabel?: string;
  stale?: boolean;
  state: FactState;
}

const RUNNING_PREDICATES = ["running", "service_running", "component_running"];
const COVERAGE_ORDER = ["COMPLETE", "PARTIAL", "FAILED", "NOT_RUN", "DISABLED"];

function latestClaim(items: ClaimView[], predicates: string[]): ClaimView | undefined {
  return items
    .filter((claim) => predicates.includes(claim.predicate) && claim.polarity === "support")
    .reduce<ClaimView | undefined>(
      (latest, claim) =>
        !latest || claim.observed_at > latest.observed_at ? claim : latest,
      undefined,
    );
}

function payloadOf(claim?: ClaimView): Record<string, unknown> {
  return (claim?.observations?.[0]?.payload || {}) as Record<string, unknown>;
}

function pidCount(claim?: ClaimView): number {
  const pids = payloadOf(claim).running_pids;
  return Array.isArray(pids) ? pids.length : 0;
}

function buildFacts(agent: AgentDetail, items: ClaimView[]): FactRow[] {
  const basis = agent.status_basis || {};
  const facts: FactRow[] = [];
  const runningClaim = latestClaim(items, RUNNING_PREDICATES);

  if (basis.running === true) {
    const count = pidCount(runningClaim);
    facts.push({
      key: "running",
      label: "运行状态",
      value: count ? `检测到 ${count} 个运行进程` : "判定时观察到运行进程",
      hint: "进程归属已确认，不代表已观测到具体调用内容",
      observedAt: runningClaim?.observed_at || agent.snapshot_projected_at,
      classLabel: evidenceClassLabel(runningClaim?.evidence_class || "E3"),
      stale: !runningClaim,
      state: "positive",
    });
  } else if (basis.running === false) {
    facts.push({
      key: "running",
      label: "运行状态",
      value: "本轮未观察到运行进程",
      observedAt: agent.snapshot_projected_at,
      state: "negative",
    });
  }

  if (basis.configured === true) {
    const configuredClaim = latestClaim(items, ["configured", "component_configured"]);
    const paths = agent.config_paths || [];
    facts.push({
      key: "configured",
      label: "配置状态",
      value: paths.length
        ? `命中 ${shortPath(paths[0])}${paths.length > 1 ? ` 等 ${paths.length} 项` : ""}`
        : "配置证据成立",
      observedAt: configuredClaim?.observed_at || agent.snapshot_projected_at,
      classLabel: evidenceClassLabel(configuredClaim?.evidence_class),
      stale: !configuredClaim,
      state: "positive",
    });
  }

  if (basis.installed === true) {
    const installedClaim = latestClaim(items, ["installed", "component_installed"]);
    const version = agent.version && agent.version !== "UNKNOWN"
      ? `版本 ${agent.version}`
      : "";
    const source = VERSION_SOURCE_LABEL[agent.version_source] || "";
    facts.push({
      key: "installed",
      label: "安装状态",
      value: ["已安装", version, source].filter(Boolean).join(" · "),
      observedAt: installedClaim?.observed_at || agent.snapshot_projected_at,
      classLabel: evidenceClassLabel(installedClaim?.evidence_class),
      stale: !installedClaim,
      state: "positive",
    });
  }

  if (!facts.length) {
    facts.push({
      key: "presence",
      label: "资产存在",
      value: PRESENCE[agent.presence]?.label || text(agent.presence),
      observedAt: agent.snapshot_projected_at,
      state: "neutral",
    });
  }
  return facts;
}

function buildConclusion(agent: AgentDetail, items: ClaimView[]): string {
  const basis = agent.status_basis || {};
  const statusLabel = agent.agent_status
    ? AGENT_STATUS[agent.agent_status]?.label || agent.agent_status
    : "状态待确认";

  if (!agent.snapshot_current) {
    return `上次判定：${statusLabel}。本轮未复核。`;
  }
  if (agent.presence === "ABSENT") {
    return "本轮完整枚举确认对象已不存在。";
  }

  if (agent.agent_status === "RUNNING") {
    const count = pidCount(latestClaim(items, RUNNING_PREDICATES));
    const support = [
      basis.installed === true ? "安装" : "",
      basis.configured === true ? "配置" : "",
    ].filter(Boolean);
    const parts = [count ? `检测到 ${count} 个运行进程` : "观察到运行进程"];
    if (support.length) parts.push(`同时存在${support.join("与")}证据`);
    return `本轮${parts.join("，")}。`;
  }

  if (agent.agent_status === "CONFIGURED") {
    const support = [
      basis.configured === true ? "配置" : "",
      basis.installed === true ? "安装" : "",
    ].filter(Boolean);
    const tail = support.length ? `${support.join("与")}证据仍然成立` : "静态证据仍然成立";
    return `本轮未观察到运行进程，${tail}。`;
  }

  if (agent.agent_status === "INSTALLED") {
    return "本轮仅确认安装状态，未发现配置或运行证据。";
  }

  return `本轮没有取得可判定的证据${agent.reason ? `：${agent.reason}` : ""}。`;
}

function buildBadges(items: ClaimView[]): string[] {
  const badges: string[] = [];
  const product = items.find((claim) => claim.predicate === "product_identity");
  if (product) {
    const assetType = text(payloadOf(product).asset_type, "");
    const label = ASSET_TYPE_LABEL[assetType];
    if (label) badges.push(label);
  }
  for (const claim of items) {
    if (claim.predicate !== "agent_capability") continue;
    const label = CAPABILITY_LABEL[claim.object_ref];
    if (label && !badges.includes(label)) badges.push(label);
  }
  return badges;
}

function scopeHint(scopeType: string, status: string): string {
  if (status === "DISABLED") return "本轮未启用该范围";
  if (status === "NOT_RUN") return "本轮未执行该范围";
  if (status === "FAILED") return "采集失败，结论可信度受限";
  if (status === "PARTIAL") return "覆盖不完整，结论可信度受限";
  switch (scopeType) {
    case "host_process_enumeration":
      return "本机运行进程已完整枚举";
    case "product_rule":
      return "产品识别规则已完整执行";
    case "project_candidate_universe":
      return "自建项目候选已完整枚举";
    case "container_deep_scan":
      return "容器内组件已完整扫描";
    case "docker_engine_enumeration":
      return "Docker 容器已完整枚举";
    case "mcp_config_enumeration":
      return "MCP 配置已完整枚举";
    case "mcp_endpoint_probing":
      return "MCP 端点已探测";
    default:
      return "范围已完整执行";
  }
}

function scopeStatus(status: string): { label: string; tone: string } {
  return COVERAGE_STATUS[status] || { label: status, tone: "neutral" };
}

function objectLabel(claim: ClaimView, agentType: string): string {
  const capability = CAPABILITY_LABEL[claim.object_ref];
  if (capability) return capability;
  if (claim.object_ref === "entity") return "本资产";
  const normalized = agentType.replace(/_/g, "-");
  if (
    claim.object_ref === agentType ||
    claim.object_ref === normalized ||
    claim.object_ref.replace(/_/g, "-") === normalized
  ) {
    return "本资产";
  }
  if (claim.object_ref.startsWith("component:")) {
    return claim.object_ref.slice("component:".length);
  }
  return claim.object_ref || "—";
}

function checkScopeLabel(check: ScopeCheck, agent: AgentDetail): string {
  if (
    check.scope_type === "product_rule" &&
    check.scope_key.replace(/-/g, "_") === agent.agent_type.replace(/-/g, "_")
  ) {
    return `${agent.name} 产品规则`;
  }
  return scopeLabel(check.scope_type, check.scope_key);
}

function observationSummary(observation: ObservationView): string {
  const payload = (observation.payload || {}) as Record<string, unknown>;
  const pids = Array.isArray(payload.running_pids) ? payload.running_pids.length : 0;
  if (pids && observation.fact_type === "running") {
    return `检测到 ${pids} 个运行进程`;
  }
  return observation.summary || observation.fact_type;
}

export function EvidencePanel({
  agent,
  claims,
  claimLimit,
  onLoadMoreClaims,
}: {
  agent: AgentDetail;
  claims?: ClaimsResponse;
  claimLimit: number;
  onLoadMoreClaims: () => void;
}) {
  const items = claims?.items || [];
  const [claimOpen, setClaimOpen] = useState<string | null>(null);
  const verification = VERIFICATION[agent.verification] || VERIFICATION.STALE;
  const facts = buildFacts(agent, items);
  const conclusion = buildConclusion(agent, items);
  const badges = buildBadges(items);
  const conflicts = agent.status_basis?.conflicts || [];
  const checks: ScopeCheck[] = agent.status_basis?.scope_checks || [];
  const sameGeneration =
    agent.snapshot_generation_id != null &&
    agent.coverage?.generation_id === agent.snapshot_generation_id;
  const showVerificationWarning =
    agent.snapshot_current &&
    ["PARTIAL", "FAILED", "NOT_CHECKED"].includes(agent.verification);

  return (
    <div className="stack">
      <SectionCard
        title="判定结论"
        extra={
          agent.snapshot_current ? null : <Tag tone="warning">上次判定</Tag>
        }
      >
        <p className="conclusion-text">{conclusion}</p>
        {conflicts.length ? (
          <div className="inline-warning">
            证据冲突：{conflicts.map((item) => PREDICATE_LABEL[item] || item).join("、")}
          </div>
        ) : null}
        {showVerificationWarning ? (
          <div className="inline-warning">
            本轮核实：{verification.label}
            {agent.reason ? ` · ${agent.reason}` : ""}
          </div>
        ) : null}
        <div className="evidence-facts">
          {facts.map((fact) => (
            <div className={`evidence-fact evidence-fact-${fact.state}`} key={fact.key}>
              <span className="evidence-fact-label">{fact.label}</span>
              <span className="evidence-fact-value" title={fact.hint}>
                {fact.value}
                {fact.stale ? <span className="evidence-note">证据已过期</span> : null}
              </span>
              <span className="evidence-fact-meta">
                {fact.classLabel ? (
                  <span className="evidence-chip">{fact.classLabel}</span>
                ) : null}
                {fact.observedAt ? (
                  <span className="mono">{time(fact.observedAt)}</span>
                ) : null}
              </span>
            </div>
          ))}
        </div>
        {badges.length ? (
          <div className="evidence-badges">
            <span className="evidence-badges-label">识别标签</span>
            <div className="chips">
              {badges.map((label) => (
                <span className="chip" key={label}>{label}</span>
              ))}
            </div>
          </div>
        ) : null}
      </SectionCard>

      <SectionCard title="判定范围">
        {checks.length ? (
          <table className="data-table compact">
            <thead>
              <tr>
                <th>检查范围</th>
                <th>核验结果</th>
                <th>说明</th>
              </tr>
            </thead>
            <tbody>
              {checks.map((check) => {
                const status = scopeStatus(check.status);
                const scope: CoverageScopeView | undefined = sameGeneration
                  ? agent.coverage.scopes.find(
                    (item) =>
                      item.scope_type === check.scope_type &&
                      item.scope_key === check.scope_key,
                  )
                  : undefined;
                const degraded = Boolean(scope && scope.own_status !== scope.effective_status);
                return (
                  <tr key={`${check.scope_type}:${check.scope_key}`}>
                    <td>
                      <span
                        className="primary-cell"
                        title={`${check.scope_type}/${check.scope_key}`}
                      >
                        {checkScopeLabel(check, agent)}
                      </span>
                    </td>
                    <td>
                      <Tag tone={status.tone}>{status.label}</Tag>
                      {scope?.truncated ? <Tag tone="warning">已截断</Tag> : null}
                      {degraded ? <Tag tone="warning">受上级范围影响</Tag> : null}
                    </td>
                    <td className="muted">{scopeHint(check.scope_type, check.status)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        ) : (
          <EmptyState title="暂无核验范围" />
        )}
      </SectionCard>

      <details className="card ledger">
        <summary className="card-head ledger-summary">
          <div>
            <h2>底层证据账本</h2>
            <div className="card-subtitle">{items.length} 条支持性记录</div>
          </div>
          <span className="card-extra">
            审计明细
            <ChevronDownIcon size="14px" className="ledger-chevron" />
          </span>
        </summary>
        <div className="card-body">
          {items.length ? (
            <div className="claim-list">
              {items.map((claim) => (
                <ClaimCard
                  key={claim.claim_id}
                  claim={claim}
                  agentType={agent.agent_type}
                  open={claimOpen === claim.claim_id}
                  onToggle={() =>
                    setClaimOpen(claimOpen === claim.claim_id ? null : claim.claim_id)
                  }
                />
              ))}
            </div>
          ) : (
            <EmptyState title="暂无取证记录" />
          )}
          <p className="note-text">暂无反驳记录（能力未接入）。</p>
          {agent.claims_summary.claim_count > items.length && claimLimit < 200 ? (
            <button
              type="button"
              className="link-button show-more-button"
              onClick={onLoadMoreClaims}
            >
              加载更多证据（已显示 {items.length} / {agent.claims_summary.claim_count}）
            </button>
          ) : null}
        </div>
      </details>

      <details className="card ledger">
        <summary className="card-head ledger-summary">
          <div>
            <h2>全机扫描覆盖</h2>
            <div className="card-subtitle">
              {agent.coverage?.available
                ? `${agent.coverage.summary.scopes} 项`
                : "无覆盖数据"}
            </div>
          </div>
          <span className="card-extra">
            扫描范围
            <ChevronDownIcon size="14px" className="ledger-chevron" />
          </span>
        </summary>
        <div className="card-body">
          <GlobalCoverage coverage={agent.coverage} />
        </div>
      </details>
    </div>
  );
}

function ClaimCard({
  claim,
  agentType,
  open,
  onToggle,
}: {
  claim: ClaimView;
  agentType: string;
  open: boolean;
  onToggle: () => void;
}) {
  const classInfo = EVIDENCE_CLASS_LABEL[claim.evidence_class] || {
    label: claim.evidence_class,
    hint: "",
  };
  return (
    <div className={`claim-card ${open ? "open" : ""}`}>
      <button type="button" className="claim-head" onClick={onToggle}>
        <span className="claim-predicate">
          {PREDICATE_LABEL[claim.predicate] || claim.predicate}
        </span>
        <span className="claim-object">{objectLabel(claim, agentType)}</span>
        <Tag tone={claim.polarity === "support" ? "success" : "danger"}>
          {claim.polarity === "support" ? "支持" : "反驳"}
        </Tag>
        <span className="claim-method" title={classInfo.hint}>{classInfo.label}</span>
        <span className="claim-time mono">
          {time(claim.observed_at)}
        </span>
        <ChevronDownIcon size="14px" className={open ? "rotate" : ""} />
      </button>
      {open ? (
        <div className="claim-body">
          <KeyValue
            items={[
              {
                label: "证据类别",
                value: `${classInfo.label}（${claim.evidence_class}）`,
              },
              {
                label: "判定方法",
                value: `${verificationMethodLabel(claim.verification_method)}（${claim.verification_method}）`,
              },
              { label: "规则", value: claim.rule.id || "—" },
              {
                label: "规则来源",
                value: claim.rule.source_path === "packaged"
                  ? "内置规则"
                  : claim.rule.source_path || "—",
              },
              {
                label: "有效期",
                value: `${time(claim.valid_from)} → ${claim.valid_to ? time(claim.valid_to) : "当前"}`,
              },
              {
                label: "Claim ID",
                value: <span className="mono">{shortId(claim.claim_id, 18)}</span>,
              },
            ]}
          />
          {claim.observations?.length ? (
            <div className="observation-list">
              {claim.observations.map((observation) => (
                <div className="observation-row" key={observation.observation_id}>
                  <span className="mono">
                    {SOURCE_LABEL[observation.source] || observation.source}
                  </span>
                  <span>{observationSummary(observation)}</span>
                  <span className="muted">{time(observation.observed_at)}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="note-text">未关联原始观测。</p>
          )}
        </div>
      ) : null}
    </div>
  );
}

function GlobalCoverage({ coverage }: { coverage?: CoverageView }) {
  if (!coverage?.available) {
    return <EmptyState title="暂无覆盖数据" />;
  }
  const counts: Record<string, number> = {};
  for (const scope of coverage.scopes) {
    counts[scope.effective_status] = (counts[scope.effective_status] || 0) + 1;
  }
  return (
    <>
      <div className="coverage-grid coverage-grid-5">
        {COVERAGE_ORDER.map((key) => {
          const status = COVERAGE_STATUS[key];
          return (
            <div className={`coverage-tile coverage-${key.toLowerCase()}`} key={key}>
              <span>{status?.label || key}</span>
              <strong>{counts[key] || 0}</strong>
            </div>
          );
        })}
      </div>
      <table className="data-table compact">
        <thead>
          <tr>
            <th>范围</th>
            <th>核验结果</th>
            <th>说明</th>
          </tr>
        </thead>
        <tbody>
          {coverage.scopes.map((scope) => {
            const status = scopeStatus(scope.effective_status);
            const degraded = scope.own_status !== scope.effective_status;
            return (
              <tr key={`${scope.scope_type}:${scope.scope_key}`}>
                <td>
                  <div className="primary-cell">
                    {scopeLabel(scope.scope_type, scope.scope_key)}
                  </div>
                  <div className="secondary-line mono">{scope.scope_key}</div>
                </td>
                <td>
                  <Tag tone={status.tone}>{status.label}</Tag>
                  {scope.truncated ? <Tag tone="warning">已截断</Tag> : null}
                  {degraded ? <Tag tone="warning">受上级范围影响</Tag> : null}
                </td>
                <td className="muted">
                  {scopeHint(scope.scope_type, scope.effective_status)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </>
  );
}