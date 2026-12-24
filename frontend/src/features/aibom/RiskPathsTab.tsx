import { Tooltip } from "tdesign-react";
import { HintLabel } from "../../components/ui";
import type { EdgeEvidence, RedteamDossier, RiskPath, Severity, TopologyNode } from "./types";

const SEVERITY_LABELS: Record<Severity, string> = {
  C: "严重",
  H: "高危",
  M: "中危",
  L: "低危",
};

const PATH_CLASS_META: Record<
  string,
  { label: string; hint: string; tone: string }
> = {
  lethal_trifecta: {
    label: "间接注入链",
    hint: "同一 Agent 同时接入不可信外部输入与高权限工具，存在间接提示词注入并触发高危操作的风险",
    tone: "danger",
  },
  direct_high_priv_sink: {
    label: "高危操作直连",
    hint: "Agent 直接挂载了含命令执行、代码执行、文件写入等高权限能力的工具",
    tone: "danger",
  },
  reachable_supply_chain_cve: {
    label: "组件漏洞可达",
    hint: "Agent 或其 MCP 服务通过有效依赖链路关联到含严重/高危或 KEV 漏洞的第三方组件",
    tone: "warning",
  },
  mcp_privilege_exposure: {
    label: "MCP 权限风险",
    hint: "MCP 服务存在敏感环境变量透传、本地目录挂载、远程连接或下游高危漏洞等暴露面",
    tone: "warning",
  },
};

const CONFIDENCE_LABELS: Record<string, string> = {
  verified_code: "代码实证",
  mcp_runtime: "MCP 运行时",
  framework_ast: "框架解析",
  manifest: "依赖清单",
  heuristic: "启发式规则",
  inferred: "推断",
  semantic: "推断",
  separate_boundary: "独立边界",
};

const SEVERITY_TEXT: Record<string, string> = {
  C: "严重",
  H: "高危",
  M: "中危",
  L: "低危",
};

interface EvidenceView {
  primary: string;
  secondary?: string;
  raw: string;
}

function rawEvidence(evidence: EdgeEvidence[]): string {
  const lines = evidence
    .map((item) => {
      const location = item.file
        ? `${item.file}${item.line ? `:${item.line}` : ""}`
        : "";
      return [location, item.detail ?? ""].filter(Boolean).join(" ");
    })
    .filter(Boolean);
  return lines.join("\n") || "—";
}

function evidenceView(path: RiskPath): EvidenceView {
  const evidence = path.evidence ?? [];
  const raw = rawEvidence(evidence);
  const first = evidence[0] ?? {};

  if (path.path_class === "mcp_privilege_exposure") {
    const envKeys = first.env_keys ?? [];
    const mounts = first.mount_paths ?? [];
    const remote = first.remote_url;
    const count = first.downstream_vuln_count ?? 0;
    const severity = first.downstream_max_severity;
    const parts: string[] = [];
    if (envKeys.length) {
      parts.push(`透传环境变量 ${envKeys.join("、")}`);
    }
    if (remote) {
      parts.push(`连接远程服务 ${remote}`);
    }
    if (mounts.length) {
      parts.push(`挂载目录 ${mounts.join("、")}`);
    }
    if (count > 0) {
      parts.push(
        `下游含 ${count} 个${SEVERITY_TEXT[severity ?? ""] ?? "风险"}漏洞`,
      );
    }
    return {
      primary: parts.join(" · ") || first.detail || "MCP 权限暴露",
      secondary: first.source_file ? `来源 ${first.source_file}` : undefined,
      raw,
    };
  }

  if (path.path_class === "reachable_supply_chain_cve") {
    const vulnItem =
      evidence.find((item) => item.vuln_id || item.fixed || item.is_kev) ??
      first;
    const fixed = vulnItem.fixed;
    const primary = `${
      vulnItem.is_kev ? "CISA KEV · " : ""
    }${fixed ? `建议升级至 ${fixed} 修复` : "暂无官方修复版本"}`;
    const vulnId = vulnItem.vuln_id || vulnItem.cve || "";
    const sourceFile = vulnItem.source_file || vulnItem.file;
    const secondary = [
      sourceFile ? `来源 ${sourceFile}` : "",
      vulnId,
    ]
      .filter(Boolean)
      .join(" · ");
    return { primary, secondary: secondary || undefined, raw };
  }

  const sinkItem =
    evidence.find((item) => item.call_snippet) ??
    evidence.find((item) => item.file && item.line) ??
    first;
  const callSnippet =
    sinkItem.call_snippet || sinkItem.detail || "高危调用";
  const location = sinkItem.file
    ? `${sinkItem.file}${sinkItem.line ? `:${sinkItem.line}` : ""}`
    : "";
  const primary = location
    ? `${location} 调用 ${callSnippet}`
    : `调用 ${callSnippet}`;
  const args = sinkItem.controllable_args ?? [];
  return {
    primary,
    secondary: args.length ? `可控参数: ${args.join("、")}` : undefined,
    raw,
  };
}

interface RiskPathsTabProps {
  dossier: RedteamDossier | null;
  nodes: TopologyNode[];
  selectedPathId: string | null;
  onSelectPath: (path: RiskPath) => void;
}

export function RiskPathsTab({
  dossier,
  nodes,
  selectedPathId,
  onSelectPath,
}: RiskPathsTabProps) {
  const paths = dossier?.risk_paths ?? [];
  const nodeLabels = new Map(nodes.map((node) => [node.id, node.label]));

  return (
    <table className="data-table compact aibom-path-table">
      <thead>
        <tr>
          <th>风险场景</th>
          <th>攻击类型</th>
          <th>利用分</th>
          <th>级别</th>
          <th>链路依据</th>
          <th>利用链路</th>
          <th>关键证据</th>
        </tr>
      </thead>
      <tbody>
        {paths.map((path, index) => {
          const selected = selectedPathId === path.id;
          const chain = path.chain.map((id) => nodeLabels.get(id) ?? id);
          const meta = PATH_CLASS_META[path.path_class] ?? {
            label: path.path_class,
            hint: "自定义风险路径类型",
            tone: "neutral",
          };
          const confidenceLabel =
            CONFIDENCE_LABELS[path.confidence] ?? path.confidence;
          const evidence = evidenceView(path);
          return (
            <tr
              key={path.id}
              className={`is-clickable${selected ? " is-selected" : ""}`}
              onClick={() => onSelectPath(path)}
            >
              <td>
                <div className="primary-cell">{path.title}</div>
                <div className="secondary-line">
                  <HintLabel
                    label={`#${index + 1} · ${path.id}`}
                    hint="按本次扫描利用分排序的临时序号，重新扫描后可能随分数变化"
                  />
                </div>
              </td>
              <td>
                <Tooltip
                  content={meta.hint}
                  placement="top-left"
                  showArrow={false}
                  delay={[300, 0]}
                >
                  <span className={`aibom-path-pill tone-${meta.tone}`}>
                    {meta.label}
                  </span>
                </Tooltip>
              </td>
              <td>
                <HintLabel
                  label={`${path.score} / 100`}
                  hint="综合漏洞/操作危害度、链路证据强度与护栏因素计算（满分 100）"
                />
              </td>
              <td>
                <span className={`aibom-sev-badge sev-${path.severity}`}>
                  {SEVERITY_LABELS[path.severity] ?? path.severity}
                </span>
              </td>
              <td>
                <span className="aibom-confidence-tag">{confidenceLabel}</span>
              </td>
              <td className="aibom-cell-chain" title={chain.join(" → ")}>
                {chain.join(" → ")}
              </td>
              <td className="aibom-cell-evidence">
                <Tooltip
                  content={
                    <span className="aibom-tooltip-pre">{evidence.raw}</span>
                  }
                  placement="top-left"
                  showArrow={false}
                  delay={[300, 0]}
                >
                  <div className="aibom-evidence-summary">
                    <div className="aibom-evidence-primary">
                      {evidence.primary}
                    </div>
                    {evidence.secondary ? (
                      <div className="aibom-evidence-secondary">
                        {evidence.secondary}
                      </div>
                    ) : null}
                  </div>
                </Tooltip>
              </td>
            </tr>
          );
        })}
        {paths.length === 0 ? (
          <tr>
            <td colSpan={7} className="aibom-empty-cell">
              暂无攻击路径
            </td>
          </tr>
        ) : null}
      </tbody>
    </table>
  );
}
