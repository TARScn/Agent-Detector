import { useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { DialogPlugin, MessagePlugin } from "tdesign-react";
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  DeleteIcon,
  OutboxIcon,
} from "tdesign-icons-react";
import {
  useAgent,
  useAgentClaims,
  useAgentMcp,
  useAgentRelations,
  useArchiveAgent,
  useDeleteAgent,
} from "../api/queries";
import { EventTable } from "../components/EventTable";
import { EvidencePanel } from "../components/EvidencePanel";
import { ShowMoreBody, ShowMoreChips } from "../components/ShowMore";
import {
  EmptyState,
  ErrorState,
  KeyValue,
  LoadingBlock,
  PageHeader,
  SectionCard,
  Tag,
} from "../components/ui";
import {
  AGENT_STATUS,
  ENTITY_KIND,
  HOOK_STATE,
  INSTANCE_STATUS,
  LIFECYCLE,
  MCP_PROBE_STATUS,
  MCP_RUN_STATUS,
  PRESENCE,
  PROTECTION,
  VERIFICATION,
  number,
  shortId,
  text,
  time,
} from "../lib/format";

const TABS = [
  { id: "overview", label: "概览" },
  { id: "behavior", label: "行为" },
  { id: "relations", label: "关系" },
  { id: "evidence", label: "证据" },
] as const;

export function AssetDetailPage() {
  const { entityId = "" } = useParams();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") || "overview") as (typeof TABS)[number]["id"];
  const [claimLimit, setClaimLimit] = useState(20);
  const agent = useAgent(entityId);
  const claims = useAgentClaims(entityId, tab === "evidence", claimLimit);
  const relations = useAgentRelations(entityId, tab === "relations");
  const mcp = useAgentMcp(entityId, tab === "relations");
  const archiveAgent = useArchiveAgent();
  const deleteAgent = useDeleteAgent();

  if (agent.isLoading) return <LoadingBlock label="读取资产详情…" />;
  if (agent.isError) {
    return (
      <ErrorState
        message={(agent.error as Error).message}
        onRetry={() => agent.refetch()}
      />
    );
  }
  const data = agent.data!;
  const status = data.agent_status ? AGENT_STATUS[data.agent_status] : null;
  const protection = PROTECTION[data.protection.summary];
  const hook = HOOK_STATE[data.protection.hook_state] || {
    label: data.protection.hook_state,
    tone: "neutral",
  };
  const verification = VERIFICATION[data.verification] || VERIFICATION.STALE;
  const presence = PRESENCE[data.presence] || PRESENCE.UNKNOWN;
  const lifecycle = LIFECYCLE[data.lifecycle] || LIFECYCLE.ACTIVE;
  const scopeChecks = data.status_basis.scope_checks || [];
  const incompleteScopes = scopeChecks.filter((check) => check.status !== "COMPLETE").length;
  const scopeKpi = scopeChecks.length
    ? `${scopeChecks.length} 项 · ${incompleteScopes ? `${incompleteScopes} 项不完整` : "完整"}`
    : "—";
  const relationComponents = relations.data?.groups.components || [];
  const componentKeys = new Set(
    relationComponents.map((item) => item.component_key),
  );
  const otherRelations = (relations.data?.items || []).filter(
    (item) =>
      !(componentKeys.has(item.to_ref) &&
        ["DEPENDS_ON", "DECLARES"].includes(item.relation_type)),
  );

  const setTab = (id: string) => {
    const next = new URLSearchParams(params);
    next.set("tab", id);
    setParams(next, { replace: true });
  };

  const isArchived = data.lifecycle === "ARCHIVED";

  const confirmArchive = () => {
    const dialog = DialogPlugin.confirm({
      header: "归档资产",
      theme: "warning",
      body: `归档后「${data.name}」将从默认资产清单中隐藏，可在“清单 → 已归档”中查看。是否继续？`,
      confirmBtn: "归档",
      cancelBtn: "取消",
      onConfirm: async () => {
        try {
          await archiveAgent.mutateAsync(data.entity_id);
          MessagePlugin.success("资产已归档");
        } catch (error) {
          MessagePlugin.error((error as Error).message);
        } finally {
          dialog.hide();
        }
      },
      onCancel: () => dialog.hide(),
      onClose: () => dialog.hide(),
    });
  };

  const confirmDelete = () => {
    const dialog = DialogPlugin.confirm({
      header: "删除已归档资产",
      theme: "danger",
      body: `将永久删除「${data.name}」的资产记录、证据、实例和关系，历史行为事件与告警仍保留。删除后无法恢复。`,
      confirmBtn: "删除",
      cancelBtn: "取消",
      onConfirm: async () => {
        try {
          await deleteAgent.mutateAsync(data.entity_id);
          MessagePlugin.success("资产已删除");
          navigate("/assets?lifecycle=ARCHIVED");
        } catch (error) {
          MessagePlugin.error((error as Error).message);
        } finally {
          dialog.hide();
        }
      },
      onCancel: () => dialog.hide(),
      onClose: () => dialog.hide(),
    });
  };

  return (
    <div className="page">
      <button type="button" className="back-link" onClick={() => navigate("/assets")}>
        <ArrowLeftIcon size="14px" /> 返回资产
      </button>
      <PageHeader
        eyebrow={text(data.agent_type)}
        title={data.name}
        actions={
          <>
            {isArchived ? (
              <button
                type="button"
                className="btn btn-danger-ghost"
                onClick={confirmDelete}
                disabled={deleteAgent.isPending}
              >
                <DeleteIcon size="16px" />
                {deleteAgent.isPending ? "删除中…" : "删除"}
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-secondary"
                onClick={confirmArchive}
                disabled={archiveAgent.isPending}
              >
                <OutboxIcon size="16px" />
                {archiveAgent.isPending ? "归档中…" : "归档"}
              </button>
            )}
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => navigate(`/events?entity_id=${encodeURIComponent(data.entity_id)}`)}
            >
              查看事件 <ArrowRightIcon size="14px" />
            </button>
          </>
        }
      />
      <div className="detail-tags">
        {status ? (
          <Tag tone={status.tone} title={data.reason || undefined}>
            状态：{status.label}
          </Tag>
        ) : (
          <Tag tone="neutral">状态待确认</Tag>
        )}
        <Tag tone={verification.tone} title={data.status_basis.unverified_reason || undefined}>
          核实：{verification.label}
        </Tag>
        <Tag tone={protection.tone} title={data.protection.basis.reason}>
          防护：{protection.label}
        </Tag>
        {data.protection.hook_state !== "UNKNOWN" ? (
          <Tag tone={hook.tone}>Hook：{hook.label}</Tag>
        ) : null}
        {data.presence !== "PRESENT" ? (
          <Tag tone={presence.tone}>存在性：{presence.label}</Tag>
        ) : null}
        {data.lifecycle !== "ACTIVE" ? (
          <Tag tone={lifecycle.tone}>{lifecycle.label}</Tag>
        ) : null}
        {data.entity_alias_status !== "OK" ? (
          <Tag tone="warning">身份待复核</Tag>
        ) : null}
      </div>

      <div className="detail-summary">
        <SummaryStat label="运行实例" value={number(data.instance_count)} />
        <SummaryStat label="会话" value={number(data.session_count)} />
        <SummaryStat label="当前证据" value={number(data.claims_summary.claim_count)} />
        <SummaryStat label="判定范围" value={scopeKpi} />
      </div>

      <div className="tabs" role="tablist">
        {TABS.map((item) => (
          <button
            type="button"
            role="tab"
            aria-selected={tab === item.id}
            className={`tab ${tab === item.id ? "active" : ""}`}
            key={item.id}
            onClick={() => setTab(item.id)}
          >
            {item.label}
          </button>
        ))}
      </div>

      {tab === "overview" ? (
        <div className="stack">
          <div className="grid grid-3">
            <SectionCard title="身份与状态">
              <KeyValue
                items={[
                  { label: "Agent 状态", value: status ? status.label : "状态待确认" },
                  { label: "存在性", value: presence.label },
                  { label: "本轮复核", value: verification.label },
                  { label: "判定依据", value: data.reason || data.reason_code || "—" },
                  { label: "资产类别", value: ENTITY_KIND[data.entity_kind || "UNKNOWN"] || "未知" },
                  { label: "Entity ID", value: <span className="mono">{shortId(data.entity_id, 18)}</span> },
                  { label: "身份别名", value: data.entity_alias_status },
                  { label: "上次快照", value: time(data.snapshot_projected_at) },
                ]}
              />
              {(data.status_basis.conflicts || []).length ? (
                <div className="inline-warning">
                  证据冲突：{(data.status_basis.conflicts || []).join("、")}
                </div>
              ) : null}
            </SectionCard>
            <SectionCard title="保护">
              <KeyValue
                items={[
                  { label: "保护摘要", value: protection.label },
                  { label: "Hook 状态", value: hook.label },
                  { label: "遥测范围", value: data.protection.basis.telemetry_scope },
                  { label: "强制验证", value: data.protection.basis.enforcement_verified ? "是" : "否" },
                ]}
              />
              <p className="note-text">{data.protection.basis.reason}</p>
            </SectionCard>
            <SectionCard title="版本与来源">
              <KeyValue
                items={[
                  { label: "版本", value: data.version || "UNKNOWN" },
                  { label: "版本来源", value: data.version_source || "unknown" },
                  { label: "宿主", value: data.origin === "docker" ? "Docker" : "本机" },
                  { label: "首次发现", value: time(data.first_seen_at) },
                  { label: "最近确认", value: time(data.last_seen_at) },
                ]}
              />
            </SectionCard>
          </div>

          <SectionCard title="运行实例" flush>
            {data.instances.length ? (
              <table className="data-table compact">
                <thead>
                  <tr>
                    <th>PID</th>
                    <th>进程</th>
                    <th>来源</th>
                    <th>启动时间</th>
                    <th>状态</th>
                  </tr>
                </thead>
                <tbody>
                  <ShowMoreBody
                    items={data.instances}
                    initial={10}
                    colSpan={5}
                    render={(instance) => (
                      <tr key={instance.instance_id}>
                        <td className="mono">{instance.pid}</td>
                        <td>
                          <div className="primary-cell">{instance.process_name || "—"}</div>
                          <div className="secondary-line mono">{shortId(instance.instance_id, 18)}</div>
                        </td>
                        <td className="muted">{instance.origin}</td>
                        <td className="muted">{time(instance.started_at)}</td>
                        <td>
                          <Tag tone={INSTANCE_STATUS[instance.status]?.tone || "neutral"}>
                            {INSTANCE_STATUS[instance.status]?.label || instance.status}
                          </Tag>
                        </td>
                      </tr>
                    )}
                  />
                </tbody>
              </table>
            ) : (
              <EmptyState title="没有运行实例" />
            )}
          </SectionCard>

          {data.components?.length ? (
            <SectionCard title="组件依赖">
              <ShowMoreChips
                items={data.components}
                initial={8}
                render={(component) => (
                  <span className="chip" key={component.component_key}>
                    {component.name} <span className="mono">{component.version}</span>
                  </span>
                )}
              />
            </SectionCard>
          ) : null}
        </div>
      ) : null}

      {tab === "behavior" ? (
        <SectionCard
          title="最近行为"
          extra={
            <button
              type="button"
              className="link-button"
              onClick={() => navigate(`/events?entity_id=${encodeURIComponent(data.entity_id)}`)}
            >
              查看全部 <ArrowRightIcon size="14px" />
            </button>
          }
          flush
        >
          {data.events.length ? (
            <EventTable events={data.events} />
          ) : (
            <EmptyState title="暂无行为事件" />
          )}
        </SectionCard>
      ) : null}

      {tab === "relations" ? (
        relations.isLoading ? (
          <LoadingBlock label="读取关系…" />
        ) : relations.isError ? (
          <ErrorState message={(relations.error as Error).message} />
        ) : (
          <div className="stack">
            <SectionCard title="组件依赖" flush>
              {relations.data?.groups.components.length ? (
                <table className="data-table compact">
                  <thead>
                    <tr>
                      <th>组件</th>
                      <th>类型</th>
                      <th>版本</th>
                      <th>关系</th>
                      <th>状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    <ShowMoreBody
                      items={relations.data.groups.components}
                      initial={10}
                      colSpan={5}
                      render={(component) => (
                        <tr key={`${component.component_key}-${component.relation_type}`}>
                          <td className="primary-cell">{component.name}</td>
                          <td className="muted">{component.kind}</td>
                          <td className="mono">{component.version}</td>
                          <td className="muted">{component.relation_type}</td>
                          <td>
                            <Tag tone={component.status === "confirmed" ? "success" : "warning"}>
                              {component.status === "confirmed" ? "已确认" : "待关联"}
                            </Tag>
                          </td>
                        </tr>
                      )}
                    />
                  </tbody>
                </table>
              ) : (
                <EmptyState title="暂无组件关系" />
              )}
            </SectionCard>
            <SectionCard title="端点" flush>
              {relations.data?.groups.endpoints.length ? (
                <table className="data-table compact">
                  <thead>
                    <tr>
                      <th>协议</th>
                      <th>地址</th>
                      <th>状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    <ShowMoreBody
                      items={relations.data.groups.endpoints}
                      initial={10}
                      colSpan={3}
                      render={(endpoint) => (
                        <tr key={endpoint.endpoint_id}>
                          <td className="mono">{endpoint.protocol}</td>
                          <td className="mono">{endpoint.address}</td>
                          <td>
                            <Tag tone={endpoint.binding_status === "confirmed" ? "success" : "warning"}>
                              {endpoint.binding_status === "confirmed" ? "已确认" : "待关联"}
                            </Tag>
                          </td>
                        </tr>
                      )}
                    />
                  </tbody>
                </table>
              ) : (
                <EmptyState title="暂无可归属端点" />
              )}
            </SectionCard>
            <SectionCard title="MCP 服务" flush>
              {mcp.data?.items.length ? (
                <table className="data-table compact">
                  <thead>
                    <tr>
                      <th>名称</th>
                      <th>传输</th>
                      <th>运行</th>
                      <th>探测</th>
                      <th>协议</th>
                      <th>工具</th>
                    </tr>
                  </thead>
                  <tbody>
                    <ShowMoreBody
                      items={mcp.data.items}
                      initial={10}
                      colSpan={6}
                      render={(server) => {
                        const run = MCP_RUN_STATUS[server.run_status]
                          || { label: server.run_status, tone: "neutral" };
                        const probe = MCP_PROBE_STATUS[server.probe_status]
                          || { label: server.probe_status, tone: "neutral" };
                        const poisoned = server.tools.filter(
                          (tool) => tool.poisoned).length;
                        return (
                          <tr key={`${server.name}-${server.source}`}>
                            <td className="primary-cell">
                              {server.name}
                              <div className="muted mono truncate"
                                title={server.source}>{server.source}</div>
                            </td>
                            <td className="muted">{server.transport}</td>
                            <td>
                              <Tag tone={run.tone}>{run.label}</Tag>
                            </td>
                            <td>
                              <Tag tone={probe.tone}
                                title={server.probe_detail || undefined}>
                                {probe.label}
                              </Tag>
                            </td>
                            <td className="muted">
                              {server.protocol_version || "—"}
                              {server.server_info ? (
                                <div className="mono truncate"
                                  title={server.server_info}>
                                  {server.server_info}
                                </div>
                              ) : null}
                            </td>
                            <td className="muted">
                              {server.tools.length || "—"}
                              {poisoned ? (
                                <Tag tone="danger">投毒 {poisoned}</Tag>
                              ) : null}
                            </td>
                          </tr>
                        );
                      }}
                    />
                  </tbody>
                </table>
              ) : (
                <EmptyState title="暂无 MCP 服务" />
              )}
            </SectionCard>

            {otherRelations.length ? (
              <SectionCard title="其他关系" flush>
                <table className="data-table compact">
                  <thead>
                    <tr>
                      <th>关系</th>
                      <th>对象</th>
                      <th>状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    <ShowMoreBody
                      items={otherRelations}
                      initial={10}
                      colSpan={3}
                      render={(item) => (
                        <tr key={`${item.relation_type}-${item.from_ref}-${item.to_ref}`}>
                          <td>{item.relation_type}</td>
                          <td className="mono">{item.label}</td>
                          <td>
                            <Tag tone={item.status === "confirmed" ? "success" : "warning"}>
                              {item.status === "confirmed" ? "已确认" : "待关联"}
                            </Tag>
                          </td>
                        </tr>
                      )}
                    />
                  </tbody>
                </table>
              </SectionCard>
            ) : null}
          </div>
        )
      ) : null}

      {tab === "evidence" ? (
        claims.isLoading ? (
          <LoadingBlock label="读取证据…" />
        ) : claims.isError ? (
          <ErrorState
            message={(claims.error as Error).message}
            onRetry={() => claims.refetch()}
          />
        ) : (
          <EvidencePanel
            agent={data}
            claims={claims.data}
            claimLimit={claimLimit}
            onLoadMoreClaims={() =>
              setClaimLimit((value) => Math.min(value + 30, 200))
            }
          />
        )
      ) : null}
    </div>
  );
}

function SummaryStat({ label, value }: { label: string; value: string }) {
  return (
    <div className="summary-stat">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}
