import { useEffect, useMemo, useRef, useState } from "react";
import { Background, Controls, ReactFlow, useNodesInitialized, useReactFlow } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { EmptyState, ErrorState, HintLabel, LoadingBlock, PageHeader, Tag } from "../components/ui";
import { DirectoryPicker } from "../features/aibom/DirectoryPicker";
import { ExposureTab } from "../features/aibom/ExposureTab";
import { RiskNode } from "../features/aibom/RiskNode";
import { RiskPathsTab } from "../features/aibom/RiskPathsTab";
import { TopologyEdge } from "../features/aibom/TopologyEdge";
import { computeLayout } from "../features/aibom/layout";
import {
  useAibomDossier,
  useAibomState,
  useAibomTopology,
  useStartAibomScan,
  useStartAibomSetup,
} from "../features/aibom/queries";
import type {
  RedteamDossier,
  RiskPath,
  RiskTopology,
  Severity,
  ToolRisk,
  TopologyNode,
  Vuln,
} from "../features/aibom/types";
import "../features/aibom/aibom.css";

const nodeTypes = { risk: RiskNode };
const edgeTypes = { topology: TopologyEdge };

const SEVERITY_LABELS: Record<Severity, string> = {
  C: "严重",
  H: "高危",
  M: "中危",
  L: "低危",
};
const SEVERITY_RANK: Record<Severity, number> = { C: 0, H: 1, M: 2, L: 3 };
const SEVERITY_COLORS: Record<Severity, string> = {
  C: "#e34d59",
  H: "#ed7b2f",
  M: "#d4a017",
  L: "#86909c",
};
const SEVERITY_ORDER: Severity[] = ["C", "H", "M", "L"];
const HIDDEN_REASON_LABELS: Record<string, string> = {
  harmless_transitive: "无害传递依赖",
  harmless_direct: "无害直接依赖",
  harmless_tool: "无害工具",
  unrelated_to_risk: "与风险无关",
  node_limit: "节点数量限制",
};

const SUMMARY_CARDS: Array<{ key: string; label: string; tone: string; hint?: string }> = [
  { key: "components", label: "组件", tone: "default" },
  { key: "vulns", label: "漏洞", tone: "danger" },
  { key: "kev_count", label: "KEV", tone: "warning" },
  { key: "risk_paths", label: "攻击路径", tone: "brand" },
  { key: "tool_risks", label: "风险工具", tone: "warning" },
  {
    key: "hidden_transitive",
    label: "已折叠组件",
    tone: "muted",
    hint: "无已知漏洞且不在攻击路径上的组件，已从拓扑图折叠以保持可读性",
  },
];

interface VulnRow {
  node: TopologyNode;
  vuln: Vuln;
}

interface ToolRiskRow {
  node: TopologyNode;
  risk: ToolRisk;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function ExternalLinkIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      width="12"
      height="12"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M6.5 3.5h6v6" />
      <path d="M12.5 3.5 5 11" />
      <path d="M11 9.2v3.3H3.5V5h3.3" />
    </svg>
  );
}

function vulnDetailUrl(vuln: Vuln): string {
  const cve = vuln.cve?.trim();
  if (cve) {
    return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
  }
  const id = vuln.id.trim();
  if (id.startsWith("GHSA-")) {
    return `https://github.com/advisories/${encodeURIComponent(id)}`;
  }
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
}

function shortestPathFromAgent(topology: RiskTopology, targetId: string): string[] {  const agent = topology.nodes.find((node) => node.layer === 0);
  if (!agent) {
    return [targetId];
  }
  if (agent.id === targetId) {
    return [agent.id];
  }
  const adjacency = new Map<string, string[]>();
  for (const edge of topology.edges) {
    const targets = adjacency.get(edge.source) ?? [];
    targets.push(edge.target);
    adjacency.set(edge.source, targets);
  }
  const queue: string[] = [agent.id];
  const parent = new Map<string, string | null>([[agent.id, null]]);
  while (queue.length > 0) {
    const current = queue.shift()!;
    for (const next of adjacency.get(current) ?? []) {
      if (parent.has(next)) {
        continue;
      }
      parent.set(next, current);
      queue.push(next);
    }
  }
  if (!parent.has(targetId)) {
    return [targetId];
  }
  const path: string[] = [];
  let cursor: string | null = targetId;
  while (cursor) {
    path.push(cursor);
    cursor = parent.get(cursor) ?? null;
  }
  return path.reverse();
}

function FitViewOnNodes({ fitKey }: { fitKey: string }) {
  const nodesInitialized = useNodesInitialized();
  const { fitView } = useReactFlow();
  const fittedFor = useRef<string | null>(null);

  useEffect(() => {
    if (fittedFor.current === fitKey) {
      return;
    }
    let cancelled = false;
    let timer: number | undefined;
    let attempts = 0;
    const run = async () => {
      if (cancelled) {
        return;
      }
      const fitted = await fitView({ padding: 0.12, duration: 0 });
      if (fitted) {
        fittedFor.current = fitKey;
        return;
      }
      attempts += 1;
      if (attempts < 20) {
        timer = window.setTimeout(() => void run(), 150);
      }
    };
    if (nodesInitialized) {
      void run();
    } else {
      timer = window.setTimeout(() => void run(), 150);
    }
    return () => {
      cancelled = true;
      if (timer !== undefined) {
        window.clearTimeout(timer);
      }
    };
  }, [nodesInitialized, fitKey, fitView]);

  return null;
}

export function AiBomPage() {
  const stateQuery = useAibomState();
  const state = stateQuery.data;
  const latestRunId = state?.latest?.run_id ?? null;
  const topologyQuery = useAibomTopology(latestRunId);
  const topology = topologyQuery.data ?? null;
  const dossierQuery = useAibomDossier(latestRunId);
  const dossier = dossierQuery.data ?? null;

  const scanMutation = useStartAibomScan();
  const setupMutation = useStartAibomSetup();

  const [directory, setDirectory] = useState("");
  const directoryInitialized = useRef(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedVulnId, setSelectedVulnId] = useState<string | null>(null);
  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);
  const [detailTab, setDetailTab] = useState<
    "paths" | "vulns" | "tools" | "pruned" | "exposure"
  >("paths");
  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [scrollTarget, setScrollTarget] = useState<{ nodeId: string; nonce: number } | null>(null);
  const tableScrollRef = useRef<HTMLDivElement | null>(null);
  const tabInitializedForRun = useRef<string | null>(null);

  useEffect(() => {
    if (state && !directoryInitialized.current) {
      directoryInitialized.current = true;
      setDirectory(state.default_dir || "");
    }
  }, [state]);

  useEffect(() => {
    setSelectedNodeId(null);
    setSelectedVulnId(null);
    setSelectedPathId(null);
    setSeverityFilter("all");
    setScrollTarget(null);
    tabInitializedForRun.current = null;
  }, [latestRunId]);

  useEffect(() => {
    if (!latestRunId || tabInitializedForRun.current === latestRunId) {
      return;
    }
    if (dossierQuery.isLoading) {
      return;
    }
    tabInitializedForRun.current = latestRunId;
    setDetailTab(dossier ? "paths" : "vulns");
  }, [latestRunId, dossier, dossierQuery.isLoading]);

  const operation = state?.operation;
  const busy = Boolean(operation?.running);
  const scanning = busy && operation?.kind === "scan";
  const setupRunning = busy && operation?.kind === "setup";
  const syncRunning = busy && operation?.kind === "sync";
  const actionPending = scanMutation.isPending || setupMutation.isPending;
  const controlsDisabled = busy || actionPending;
  const environmentReady = Boolean(state?.toolchain.ready && state?.offline_db.ready);

  useEffect(() => {
    if (!busy) {
      return;
    }
    const timer = window.setInterval(() => {
      void stateQuery.refetch();
    }, 800);
    return () => window.clearInterval(timer);
  }, [busy, stateQuery.refetch]);

  const missingParts = [...(state?.toolchain.missing ?? [])];
  if (state && !state.offline_db.ready) {
    missingParts.push("离线漏洞库");
  }
  const missingHint = missingParts.length ? `缺少: ${missingParts.join("、")}` : "";

  const handlePrimary = async () => {
    setActionError(null);
    try {
      if (!environmentReady) {
        await setupMutation.mutateAsync();
      } else {
        await scanMutation.mutateAsync(directory.trim());
      }
    } catch (error) {
      setActionError(errorMessage(error));
    }
  };

  const selectedPath = useMemo(
    () => dossier?.risk_paths.find((path) => path.id === selectedPathId) ?? null,
    [dossier, selectedPathId],
  );

  const activePath = useMemo(() => {
    if (selectedPath) {
      return selectedPath.chain;
    }
    if (!topology || !selectedNodeId) {
      return null;
    }
    return shortestPathFromAgent(topology, selectedNodeId);
  }, [topology, selectedNodeId, selectedPath]);

  const layout = useMemo(
    () => (topology ? computeLayout(topology, activePath) : { nodes: [], edges: [] }),
    [topology, activePath],
  );

  const vulnRows = useMemo<VulnRow[]>(() => {
    if (!topology) {
      return [];
    }
    const rows: VulnRow[] = [];
    for (const node of topology.nodes) {
      for (const vuln of node.vulns ?? []) {
        rows.push({ node, vuln });
      }
    }
    rows.sort(
      (left, right) =>
        SEVERITY_RANK[left.vuln.severity] - SEVERITY_RANK[right.vuln.severity] ||
        left.node.label.localeCompare(right.node.label) ||
        left.vuln.id.localeCompare(right.vuln.id),
    );
    return rows;
  }, [topology]);

  const filteredVulnRows = useMemo(
    () =>
      severityFilter === "all"
        ? vulnRows
        : vulnRows.filter((row) => row.vuln.severity === severityFilter),
    [vulnRows, severityFilter],
  );

  const toolRiskRows = useMemo<ToolRiskRow[]>(() => {
    if (!topology) {
      return [];
    }
    const rows: ToolRiskRow[] = [];
    for (const node of topology.nodes) {
      for (const risk of node.risks ?? []) {
        rows.push({ node, risk });
      }
    }
    rows.sort((left, right) => {
      const leftRank = SEVERITY_RANK[(left.risk.severity ?? "M") as Severity] ?? 9;
      const rightRank = SEVERITY_RANK[(right.risk.severity ?? "M") as Severity] ?? 9;
      return leftRank - rightRank || left.node.label.localeCompare(right.node.label);
    });
    return rows;
  }, [topology]);

  const hiddenComponents = topology?.meta.hidden_components ?? [];
  const selectedNode = topology?.nodes.find((node) => node.id === selectedNodeId) ?? null;
  const summary = topology?.meta.summary ?? {};

  const selectNode = (nodeId: string, vulnId?: string) => {
    setSelectedPathId(null);
    setSelectedNodeId(nodeId);
    setSelectedVulnId(vulnId ?? null);
    const node = topology?.nodes.find((item) => item.id === nodeId);
    if (node?.vulns?.length) {
      setDetailTab("vulns");
      if (vulnId) {
        setSeverityFilter("all");
      }
    } else if (node && (node.risks?.length || node.risk_level)) {
      setDetailTab("tools");
    }
  };

  const selectFromGraph = (nodeId: string) => {
    setSelectedPathId(null);
    selectNode(nodeId);
    const node = topology?.nodes.find((item) => item.id === nodeId);
    if (node?.vulns?.length) {
      setDetailTab("vulns");
      setSeverityFilter("all");
      setSelectedVulnId(null);
      setScrollTarget((previous) => ({ nodeId, nonce: (previous?.nonce ?? 0) + 1 }));
    } else if (node && (node.risks?.length || node.risk_level)) {
      setDetailTab("tools");
      setScrollTarget((previous) => ({ nodeId, nonce: (previous?.nonce ?? 0) + 1 }));
    }
  };

  const selectPath = (path: RiskPath) => {
    setSelectedPathId(path.id);
    setSelectedNodeId(null);
    setSelectedVulnId(null);
    setDetailTab("paths");
  };

  const exportDossier = () => {
    if (!dossier) {
      return;
    }
    const blob = new Blob([JSON.stringify(dossier, null, 2) + "\n"], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `redteam_dossier-${latestRunId ?? "latest"}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  useEffect(() => {
    if (!scrollTarget || (detailTab !== "vulns" && detailTab !== "tools")) {
      return;
    }
    const container = tableScrollRef.current;
    if (!container) {
      return;
    }
    const targetRow = Array.from(
      container.querySelectorAll<HTMLElement>("tr[data-node-id]"),
    ).find((row) => row.dataset.nodeId === scrollTarget.nodeId);
    if (!targetRow) {
      return;
    }
    const containerRect = container.getBoundingClientRect();
    const rowRect = targetRow.getBoundingClientRect();
    const headerHeight =
      container.querySelector("thead")?.getBoundingClientRect().height ?? 0;
    const targetTop =
      container.scrollTop + (rowRect.top - containerRect.top) - headerHeight - 4;
    container.scrollTop = Math.max(0, targetTop);
  }, [scrollTarget, detailTab]);

  const clearSelection = () => {
    setSelectedNodeId(null);
    setSelectedVulnId(null);
    setSelectedPathId(null);
  };

  const operationError =
    actionError || (operation && !operation.running ? operation.error : null);
  let statusText = "就绪";
  let statusClass = "";
  if (busy) {
    statusText = operation?.step || "处理中";
    statusClass = "is-running";
  } else if (operationError) {
    statusText = operationError;
    statusClass = "is-error";
  } else if (!environmentReady) {
    statusText = "运行环境未就绪";
  }

  const statusTitle =
    actionError ||
    (busy ? operation?.step : operation?.error) ||
    (!environmentReady ? missingHint : "") ||
    statusText;

  const primaryLabel = setupRunning
    ? "准备中…"
    : scanning
      ? "扫描中…"
      : syncRunning
        ? "更新中…"
        : busy
          ? "处理中…"
          : actionPending
            ? "提交中…"
            : environmentReady
              ? "开始扫描"
              : "准备运行环境";

  const primaryDisabled =
    controlsDisabled || (environmentReady && !directory.trim());

  return (
    <div className="page aibom-page">
      <PageHeader
        eyebrow="监测 / AI-BOM"
        title="AI-BOM"
        actions={
          <div className="aibom-header-actions">
            {state?.offline_db.synced_at ? (
              <Tag tone="neutral" dot={false}>
                离线库 {state.offline_db.synced_at.slice(0, 10)}
              </Tag>
            ) : null}
            <button
              type="button"
              className="btn btn-secondary aibom-export-button"
              onClick={exportDossier}
              disabled={!dossier}
            >
              导出评估报告（JSON）
            </button>
          </div>
        }
      />

      {stateQuery.isLoading ? (
        <LoadingBlock label="加载中…" />
      ) : stateQuery.isError ? (
        <ErrorState
          message={errorMessage(stateQuery.error)}
          onRetry={() => void stateQuery.refetch()}
        />
      ) : (
        <>
          <section className="card aibom-summary-strip" aria-label="扫描摘要">
            {SUMMARY_CARDS.map((card) => (
              <div key={card.key} className={`aibom-summary-cell tone-${card.tone}`}>
                <span className="aibom-summary-label">
                  {card.hint ? (
                    <HintLabel label={card.label} hint={card.hint} />
                  ) : (
                    card.label
                  )}
                </span>
                <strong className="aibom-summary-value">{summary[card.key] ?? 0}</strong>
              </div>
            ))}
          </section>

          <section className="card aibom-scan-card">
            <label className="aibom-scan-label" htmlFor="aibom-scan-directory">
              工作目录
            </label>
            <input
              id="aibom-scan-directory"
              className="aibom-path-input"
              value={directory}
              onChange={(event) => setDirectory(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter" && !primaryDisabled) {
                  void handlePrimary();
                }
              }}
              placeholder="输入或选择要扫描的目录"
              spellCheck={false}
              disabled={controlsDisabled || scanning}
            />
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setPickerOpen(true)}
              disabled={controlsDisabled}
            >
              选择目录
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handlePrimary()}
              disabled={primaryDisabled}
            >
              {primaryLabel}
            </button>
            <div
              className={`aibom-scan-status ${statusClass}`}
              title={statusTitle}
            >
              {busy ? (
                <span className="aibom-spinner" aria-hidden="true" />
              ) : (
                <span className="aibom-status-dot" aria-hidden="true" />
              )}
              <span className="aibom-scan-status-text">{statusText}</span>
            </div>
          </section>

          {topologyQuery.isLoading && !topology ? (
            <section className="card aibom-state-card">
              <LoadingBlock label="加载中…" />
            </section>
          ) : topologyQuery.isError ? (
            <section className="card aibom-state-card">
              <ErrorState
                message={errorMessage(topologyQuery.error)}
                onRetry={() => void topologyQuery.refetch()}
              />
            </section>
          ) : !topology ? (
            <section className="card aibom-state-card">
              <EmptyState title="尚未生成风险拓扑" />
            </section>
          ) : (
            <>
              <section className="card aibom-graph-card">
                <div className="aibom-graph-head">
                  <h2>依赖风险拓扑</h2>
                  <div className="aibom-graph-extra">
                    <div className="aibom-legend">
                      {SEVERITY_ORDER.map((severity) => (
                        <span key={severity} className="aibom-legend-item">
                          <i style={{ background: SEVERITY_COLORS[severity] }} />
                          {SEVERITY_LABELS[severity]}
                        </span>
                      ))}
                      <span className="aibom-legend-item">
                        <i className="legend-kev" />
                        KEV
                      </span>
                      <span className="aibom-legend-item">
                        <i className="legend-tool" />
                        工具风险
                      </span>
                      <span className="aibom-legend-item">
                        <i className="legend-dashed" />
                        未命中
                      </span>
                    </div>
                    {selectedPath ? (
                      <div className="aibom-selection-chip">
                        <span>已选：{selectedPath.title}</span>
                        <button type="button" className="aibom-link-button" onClick={clearSelection}>
                          清除高亮
                        </button>
                      </div>
                    ) : selectedNode ? (
                      <div className="aibom-selection-chip">
                        <span>已选：{selectedNode.label}</span>
                        <button type="button" className="aibom-link-button" onClick={clearSelection}>
                          清除高亮
                        </button>
                      </div>
                    ) : (
                      <span className="aibom-selection-hint">点击节点或下方条目查看路径</span>
                    )}
                  </div>
                </div>
                <div className="aibom-graph-body">
                  <ReactFlow
                    key={latestRunId ?? topology.meta.repo}
                    nodes={layout.nodes}
                    edges={layout.edges}
                    nodeTypes={nodeTypes}
                    edgeTypes={edgeTypes}
                    minZoom={0.25}
                    maxZoom={1.8}
                    nodesDraggable={false}
                    nodesConnectable={false}
                    elementsSelectable={false}
                    onNodeClick={(_, node) => selectFromGraph(node.id)}
                    onPaneClick={clearSelection}
                    proOptions={{ hideAttribution: true }}
                  >
                    <FitViewOnNodes fitKey={latestRunId ?? topology.meta.repo} />
                    <Background color="#e6e8eb" gap={22} size={1.2} />
                    <Controls showInteractive={false} />
                  </ReactFlow>
                </div>
              </section>

              <section className="card aibom-details-card">
                <div className="aibom-details-head">
                  <div className="tabs" role="tablist" aria-label="明细视图">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={detailTab === "paths"}
                      className={`tab ${detailTab === "paths" ? "active" : ""}`}
                      onClick={() => setDetailTab("paths")}
                    >
                      攻击路径
                      <span className="tab-count">{dossier?.risk_paths.length ?? 0}</span>
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={detailTab === "vulns"}
                      className={`tab ${detailTab === "vulns" ? "active" : ""}`}
                      onClick={() => setDetailTab("vulns")}
                    >
                      漏洞明细
                      <span className="tab-count">{vulnRows.length}</span>
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={detailTab === "tools"}
                      className={`tab ${detailTab === "tools" ? "active" : ""}`}
                      onClick={() => setDetailTab("tools")}
                    >
                      工具风险
                      <span className="tab-count">{toolRiskRows.length}</span>
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={detailTab === "pruned"}
                      className={`tab ${detailTab === "pruned" ? "active" : ""}`}
                      onClick={() => setDetailTab("pruned")}
                    >
                      <HintLabel
                        label="已折叠组件"
                        hint="无已知漏洞且不在攻击路径上的组件，已从拓扑图折叠以保持可读性"
                      />
                      <span className="tab-count">{hiddenComponents.length}</span>
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={detailTab === "exposure"}
                      className={`tab ${detailTab === "exposure" ? "active" : ""}`}
                      onClick={() => setDetailTab("exposure")}
                    >
                      Prompt 与 MCP
                      <span className="tab-count">
                        {(dossier?.target.system_prompts.length ?? 0) +
                          (dossier?.target.mcp_exposure.length ?? 0)}
                      </span>
                    </button>
                  </div>
                  {detailTab === "vulns" ? (
                    <div className="segmented" role="group" aria-label="严重度筛选">
                      <button
                        type="button"
                        className={`segment ${severityFilter === "all" ? "active" : ""}`}
                        onClick={() => setSeverityFilter("all")}
                      >
                        全部
                      </button>
                      {SEVERITY_ORDER.map((severity) => {
                        const count = vulnRows.filter(
                          (row) => row.vuln.severity === severity,
                        ).length;
                        return (
                          <button
                            key={severity}
                            type="button"
                            className={`segment ${severityFilter === severity ? "active" : ""}`}
                            onClick={() => setSeverityFilter(severity)}
                          >
                            {SEVERITY_LABELS[severity]}
                            <span className="segment-count">{count}</span>
                          </button>
                        );
                      })}
                    </div>
                  ) : null}
                </div>

                <div className="aibom-table-scroll" ref={tableScrollRef}>
                  {detailTab === "paths" ? (
                    dossierQuery.isLoading ? (
                      <LoadingBlock label="加载中…" />
                    ) : dossierQuery.isError ? (
                      <ErrorState
                        message={errorMessage(dossierQuery.error)}
                        onRetry={() => void dossierQuery.refetch()}
                      />
                    ) : (
                      <RiskPathsTab
                        dossier={dossier}
                        nodes={topology.nodes}
                        selectedPathId={selectedPathId}
                        onSelectPath={selectPath}
                      />
                    )
                  ) : null}

                  {detailTab === "vulns" ? (
                    <table className="data-table compact">
                      <thead>
                        <tr>
                          <th>组件</th>
                          <th>漏洞编号</th>
                          <th>级别</th>
                          <th>修复版本</th>
                          <th>CISA KEV</th>
                          <th>详情</th>
                          <th>说明</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredVulnRows.map((row) => {
                          const selectedComponent = selectedNodeId === row.node.id;
                          const selected = selectedComponent && selectedVulnId === row.vuln.id;
                          return (
                            <tr
                              key={`${row.node.id}:${row.vuln.id}`}
                              data-node-id={row.node.id}
                              className={`is-clickable${selectedComponent ? " is-component-selected" : ""}${selected ? " is-selected" : ""}`}
                              onClick={() => selectNode(row.node.id, row.vuln.id)}
                            >
                              <td>
                                <div className="primary-cell">{row.node.label}</div>
                                <div className="secondary-line">{row.node.subtitle}</div>
                              </td>
                              <td>
                                <div className="primary-cell mono">{row.vuln.id}</div>
                                {row.vuln.cve ? (
                                  <div className="secondary-line mono">{row.vuln.cve}</div>
                                ) : null}
                              </td>
                              <td>
                                <span className={`aibom-sev-badge sev-${row.vuln.severity}`}>
                                  {SEVERITY_LABELS[row.vuln.severity]}
                                </span>
                              </td>
                              <td className="mono">{row.vuln.fixed ?? "—"}</td>
                              <td>
                                {row.vuln.is_kev ? (
                                  <span className="aibom-kev-badge">是</span>
                                ) : (
                                  <span className="aibom-kev-no">否</span>
                                )}
                              </td>
                              <td className="aibom-cell-detail">
                                <a
                                  className="aibom-detail-link"
                                  href={vulnDetailUrl(row.vuln)}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  title={vulnDetailUrl(row.vuln)}
                                  aria-label={`查看 ${row.vuln.cve ?? row.vuln.id} 详情`}
                                  onClick={(event) => event.stopPropagation()}
                                >
                                  查看详情
                                  <ExternalLinkIcon />
                                </a>
                              </td>
                              <td className="aibom-cell-summary" title={row.vuln.summary ?? ""}>
                                {row.vuln.summary || "—"}
                              </td>
                            </tr>
                          );
                        })}
                        {filteredVulnRows.length === 0 ? (
                          <tr>
                            <td colSpan={7} className="aibom-empty-cell">
                              没有匹配的漏洞
                            </td>
                          </tr>
                        ) : null}
                      </tbody>
                    </table>
                  ) : null}

                  {detailTab === "tools" ? (
                    <table className="data-table compact">
                      <thead>
                        <tr>
                          <th>节点</th>
                          <th>风险</th>
                          <th>级别</th>
                          <th>OWASP 映射</th>
                          <th>说明</th>
                        </tr>
                      </thead>
                      <tbody>
                        {toolRiskRows.map((row, index) => {
                          const selected = selectedNodeId === row.node.id;
                          const severity = (row.risk.severity ?? "M") as Severity;
                          return (
                            <tr
                              key={`${row.node.id}:${index}`}
                              data-node-id={row.node.id}
                              className={`is-clickable${selected ? " is-selected" : ""}`}
                              onClick={() => selectNode(row.node.id)}
                            >
                              <td>
                                <div className="primary-cell">{row.node.label}</div>
                                <div className="secondary-line">{row.node.subtitle}</div>
                              </td>
                              <td>{row.risk.name}</td>
                              <td>
                                <span className={`aibom-sev-badge sev-${severity}`}>
                                  {SEVERITY_LABELS[severity] ?? severity}
                                </span>
                              </td>
                              <td className="aibom-cell-owasp">
                                {row.risk.owasp?.join(" · ") || "—"}
                              </td>
                              <td className="aibom-cell-summary" title={row.risk.description ?? ""}>
                                {row.risk.description || "—"}
                              </td>
                            </tr>
                          );
                        })}
                        {toolRiskRows.length === 0 ? (
                          <tr>
                            <td colSpan={5} className="aibom-empty-cell">
                              未识别到工具风险
                            </td>
                          </tr>
                        ) : null}
                      </tbody>
                    </table>
                  ) : null}

                  {detailTab === "pruned" ? (
                    <table className="data-table compact">
                      <thead>
                        <tr>
                          <th>组件</th>
                          <th>版本</th>
                          <th>生态</th>
                          <th>原因</th>
                        </tr>
                      </thead>
                      <tbody>
                        {hiddenComponents.length === 0 ? (
                          <tr>
                            <td colSpan={4} className="aibom-empty-cell">
                              无已隐藏组件
                            </td>
                          </tr>
                        ) : (
                          hiddenComponents.map((component) => (
                            <tr key={component.id}>
                              <td>{component.label}</td>
                              <td className="mono">{component.version ?? "—"}</td>
                              <td>{component.ecosystem ?? "—"}</td>
                              <td>
                                {HIDDEN_REASON_LABELS[component.reason ?? ""] ??
                                  component.reason ??
                                  "—"}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  ) : null}

                  {detailTab === "exposure" ? (
                    dossierQuery.isLoading ? (
                      <LoadingBlock label="加载中…" />
                    ) : dossierQuery.isError ? (
                      <ErrorState
                        message={errorMessage(dossierQuery.error)}
                        onRetry={() => void dossierQuery.refetch()}
                      />
                    ) : (
                      <ExposureTab dossier={dossier} />
                    )
                  ) : null}
                </div>
              </section>
            </>
          )}
        </>
      )}

      <DirectoryPicker
        open={pickerOpen}
        initialPath={directory || state?.default_dir || ""}
        onClose={() => setPickerOpen(false)}
        onSelect={(path) => {
          setDirectory(path);
          setPickerOpen(false);
          setActionError(null);
        }}
      />
    </div>
  );
}
