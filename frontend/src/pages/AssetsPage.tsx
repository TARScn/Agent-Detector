import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { MessagePlugin } from "tdesign-react";
import { RefreshIcon, SearchIcon } from "tdesign-icons-react";
import { useAgents, useScan, useScanning } from "../api/queries";
import type { AgentRow } from "../api/types";
import { ListPager } from "../components/ListPager";
import { EmptyState, ErrorState, LoadingBlock, PageHeader, Tag } from "../components/ui";
import { readPage, readPageSize, withListParams } from "../lib/listParams";
import {
  AGENT_STATUS,
  ENTITY_KIND,
  LIFECYCLE,
  PROTECTION,
  VERIFICATION,
  number,
  time,
  unverifiedSuffix,
} from "../lib/format";

export function AssetsPage() {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState(params.get("q") || "");
  const [status, setStatus] = useState(params.get("agent_status") || "");
  const [protection, setProtection] = useState(params.get("protection") || "");
  // 清单下拉值即 lifecycle；"" 是默认清单口径（ACTIVE+WATCH，归档隐藏），
  // "ALL" 是前端哨兵（含归档的完整清单）。
  const [lifecycle, setLifecycle] = useState(
    params.get("lifecycle") || "",
  );
  const page = readPage(params);
  const pageSize = readPageSize(params);

  const filterKey = [
    params.get("q"),
    params.get("agent_status"),
    params.get("protection"),
    params.get("lifecycle"),
    params.get("needs_verification"),
  ].join("|");

  useEffect(() => {
    setQ(params.get("q") || "");
    setStatus(params.get("agent_status") || "");
    setProtection(params.get("protection") || "");
    setLifecycle(params.get("lifecycle") || "");
    // Sync drafts on back/forward, but not when only page/page_size changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterKey]);

  const query = useMemo(() => {
    const lifecycleParam = params.get("lifecycle") || "";
    return {
      q: params.get("q") || undefined,
      agent_status: params.get("agent_status") || undefined,
      protection: params.get("protection") || undefined,
      lifecycle:
        lifecycleParam === "ALL" || lifecycleParam === ""
          ? undefined
          : lifecycleParam,
      needs_verification:
        params.get("needs_verification") === "true" || undefined,
      include_removed:
        lifecycleParam === "ALL" || lifecycleParam === "ARCHIVED"
          ? true
          : undefined,
      limit: pageSize,
      offset: (page - 1) * pageSize,
    };
  }, [params, page, pageSize]);
  const agents = useAgents(query);
  const scan = useScan();
  const scanRunning = useScanning();
  const scanning = scan.isPending || scanRunning;
  const total = agents.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const currentPage = Math.min(page, pages);

  useEffect(() => {
    if (agents.data && page > pages) {
      setParams(withListParams(params, pages, pageSize), { replace: true });
    }
  }, [agents.data, page, pages, pageSize, params, setParams]);

  const runScan = async () => {
    try {
      const result = await scan.mutateAsync();
      MessagePlugin.success(`扫描完成：${result.entities} 个资产`);
    } catch (error) {
      MessagePlugin.error((error as Error).message);
    }
  };

  const apply = (event: React.FormEvent) => {
    event.preventDefault();
    const next = new URLSearchParams();
    if (q.trim()) next.set("q", q.trim());
    if (status) next.set("agent_status", status);
    if (protection) next.set("protection", protection);
    if (lifecycle) next.set("lifecycle", lifecycle);
    if (params.get("needs_verification") === "true") {
      next.set("needs_verification", "true");
    }
    setParams(withListParams(next, 1, pageSize));
  };

  const reset = () => {
    setQ("");
    setStatus("");
    setProtection("");
    setLifecycle("");
    setParams(withListParams(new URLSearchParams(), 1, pageSize));
  };

  const items = agents.data?.items || [];

  return (
    <div className="page">
      <PageHeader
        eyebrow="监测 / 资产"
        title="资产"
        actions={
          <button
            type="button"
            className="btn btn-primary"
            onClick={runScan}
            disabled={scanning}
          >
            <RefreshIcon size="16px" />
            {scanning ? "扫描中…" : "立即扫描"}
          </button>
        }
      />

      <form className="filter-bar" onSubmit={apply}>
        <label className="field search-field">
          <SearchIcon size="15px" />
          <input
            value={q}
            onChange={(event) => setQ(event.target.value)}
            placeholder="名称 / 类型 / 厂商"
          />
        </label>
        <label className="field">
          <span>状态</span>
          <select value={status} onChange={(event) => setStatus(event.target.value)}>
            <option value="">全部</option>
            <option value="RUNNING">运行中</option>
            <option value="CONFIGURED">已配置</option>
            <option value="INSTALLED">已安装</option>
            <option value="UNKNOWN">未知</option>
          </select>
        </label>
        <label className="field">
          <span>保护</span>
          <select value={protection} onChange={(event) => setProtection(event.target.value)}>
            <option value="">全部</option>
            <option value="PROTECTED">已验证阻断</option>
            <option value="MONITOR_ONLY">仅监测</option>
            <option value="UNPROTECTED">未保护</option>
            <option value="UNKNOWN">未知</option>
          </select>
        </label>
        <label className="field">
          <span>清单</span>
          <select value={lifecycle} onChange={(event) => setLifecycle(event.target.value)}>
            <option value="">未归档</option>
            <option value="ALL">全部</option>
            <option value="ACTIVE">在用</option>
            <option value="WATCH">待复核</option>
            <option value="ARCHIVED">已归档</option>
          </select>
        </label>
        <button type="submit" className="btn btn-primary">
          筛选
        </button>
        <button type="button" className="btn btn-ghost" onClick={reset}>
          重置
        </button>
        <span className="filter-summary">共 {number(total)} 个实体</span>
      </form>

      {agents.isLoading ? (
        <LoadingBlock label="读取资产清单…" />
      ) : agents.isError ? (
        <ErrorState message={(agents.error as Error).message} onRetry={() => agents.refetch()} />
      ) : total === 0 ? (
        <EmptyState title="没有匹配的资产" />
      ) : (
        <section className="card card-flush">
          <table className="data-table">
            <thead>
              <tr>
                <th>Agent / 应用</th>
                <th>状态</th>
                <th>保护</th>
                <th>版本</th>
                <th className="num">实例 / 会话</th>
                <th>最近确认</th>
                <th>关注项</th>
              </tr>
            </thead>
            <tbody>
              {items.map((agent) => (
                <AssetRow
                  key={agent.entity_id}
                  agent={agent}
                  onClick={() => navigate(`/assets/${encodeURIComponent(agent.entity_id)}`)}
                />
              ))}
            </tbody>
          </table>
          <ListPager
            page={currentPage}
            pageSize={pageSize}
            total={total}
            onPageChange={(nextPage) =>
              setParams(withListParams(params, nextPage, pageSize))
            }
            onPageSizeChange={(nextSize) =>
              setParams(withListParams(params, 1, nextSize))
            }
            disabled={agents.isFetching}
          />
        </section>
      )}
    </div>
  );
}

function AssetRow({ agent, onClick }: { agent: AgentRow; onClick: () => void }) {
  const status = agent.agent_status ? AGENT_STATUS[agent.agent_status] : null;
  const verification = VERIFICATION[agent.verification] || VERIFICATION.STALE;
  const lifecycle = LIFECYCLE[agent.lifecycle] || LIFECYCLE.ACTIVE;
  const protection = PROTECTION[agent.protection.summary];
  const suffix = unverifiedSuffix(agent.verification);
  const attention: string[] = [];
  if (suffix) attention.push("未复核");
  if (agent.entity_alias_status !== "OK") attention.push("身份待复核");
  if ((agent.status_basis.conflicts || []).length) attention.push("证据冲突");
  if (agent.component_count) attention.push(`组件 ${agent.component_count}`);

  return (
    <tr className="clickable" onClick={onClick}>
      <td>
        <div className="primary-cell">{agent.name}</div>
        <div className="secondary-line">
          {agent.agent_type}
          {agent.entity_kind ? ` · ${ENTITY_KIND[agent.entity_kind] || agent.entity_kind}` : ""}
          {agent.origin === "docker" ? " · 容器" : ""}
        </div>
      </td>
      <td>
        {status ? (
          <Tag tone={status.tone} title={verification.label}>
            {status.label}
            {suffix}
          </Tag>
        ) : (
          <Tag tone="neutral">状态待确认</Tag>
        )}
        {agent.lifecycle !== "ACTIVE" ? (
          <Tag tone={lifecycle.tone}>{lifecycle.label}</Tag>
        ) : null}
      </td>
      <td>
        <Tag tone={protection.tone} title={agent.protection.basis.reason}>
          {protection.label}
        </Tag>
      </td>
      <td className="mono">{agent.version || "UNKNOWN"}</td>
      <td className="num">
        {number(agent.instance_count)} / {number(agent.session_count)}
      </td>
      <td className="muted mono">{time(agent.last_seen_at)}</td>
      <td>
        <div className="attention-tags">
          {attention.length ? (
            attention.slice(0, 3).map((item) => (
              <span className="mini-flag" key={item}>
                {item}
              </span>
            ))
          ) : (
            <span className="muted">—</span>
          )}
        </div>
      </td>
    </tr>
  );
}