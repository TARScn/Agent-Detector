import { Handle, Position, type NodeProps } from "@xyflow/react";
import type { RiskFlowNode } from "./layout";
import type { Severity } from "./types";

const KIND_LABELS: Record<string, string> = {
  agent: "Agent",
  mcp: "MCP",
  model: "模型",
  tool: "工具",
  service: "服务",
  dependency: "依赖",
};

const SEVERITY_ORDER: Severity[] = ["C", "H", "M", "L"];
const SEVERITY_LABELS: Record<Severity, string> = {
  C: "严重",
  H: "高危",
  M: "中危",
  L: "低危",
};

export function RiskNode({ data }: NodeProps<RiskFlowNode>) {
  const { node, highlighted, dimmed } = data;
  const layerLabel =
    node.layer === 2 ? "直接依赖" : node.layer === 3 ? "传递依赖" : KIND_LABELS[node.kind] ?? node.kind;
  const counts = node.severity_counts ?? { C: 0, H: 0, M: 0, L: 0 };
  const hasSeverity = SEVERITY_ORDER.some((severity) => (counts[severity] ?? 0) > 0);
  const hasKev = (node.vulns ?? []).some((vuln) => vuln.is_kev);
  const hasToolRisk = Boolean(node.risk_level);
  const showClean = !hasSeverity && !hasKev && !hasToolRisk;

  const classes = [
    "aibom-risk-node",
    `layer-${node.layer}`,
    `kind-${node.kind}`,
    highlighted ? "is-highlighted" : "",
    dimmed ? "is-dimmed" : "",
    !node.in_scope ? "is-out-of-scope" : "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <div className={classes}>
      <Handle type="target" position={Position.Left} className="aibom-risk-handle" isConnectable={false} />
      <div className="aibom-risk-node-head">
        <span className={`aibom-kind-pill kind-pill-${node.kind}`}>{layerLabel}</span>
        <span className="aibom-risk-node-title" title={node.label}>
          {node.label}
        </span>
      </div>
      <div className="aibom-risk-node-sub" title={node.subtitle ?? ""}>
        {node.subtitle}
      </div>
      <div className="aibom-risk-node-badges">
        {SEVERITY_ORDER.map((severity) =>
          (counts[severity] ?? 0) > 0 ? (
            <span key={severity} className={`aibom-sev-badge sev-${severity}`}>
              {SEVERITY_LABELS[severity]} {counts[severity]}
            </span>
          ) : null,
        )}
        {hasKev ? <span className="aibom-kev-badge">KEV</span> : null}
        {hasToolRisk ? (
          <span className={`aibom-tool-risk-badge risk-${node.risk_level}`}>
            工具风险 {node.risk_level ? SEVERITY_LABELS[node.risk_level] : ""}
          </span>
        ) : null}
        {node.boundary === "separate" ? (
          <span className="aibom-boundary-badge">独立边界</span>
        ) : null}
        {showClean ? (
          <span className="aibom-clean-badge">
            {node.layer === 0 ? "入口" : node.in_scope ? "路径节点" : "未命中"}
          </span>
        ) : null}
      </div>
      <Handle type="source" position={Position.Right} className="aibom-risk-handle" isConnectable={false} />
    </div>
  );
}
