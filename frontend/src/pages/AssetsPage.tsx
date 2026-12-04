import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { MessagePlugin } from "tdesign-react";
import { RefreshIcon, SearchIcon } from "tdesign-icons-react";
import { useAgents, useOverview, useScan, useScanning } from "../api/queries";
import type { AgentRow, InventoryBucket } from "../api/types";
import { ListPager } from "../components/ListPager";
import {
  EmptyState,
  ErrorState,
  LoadingBlock,
  PageHeader,
  Tabs,
  Tag,
  type TabItem,
} from "../components/ui";
import { readPage, readPageSize, withListParams } from "../lib/listParams";
import {
  ATTENTION_REASON,
  ENTITY_KIND,
  PROTECTION_DISPLAY,
  RUN_STATE,
  freshnessNoticeText,
  number,
  runStateLabel,
  time,
} from "../lib/format";

const BUCKETS: InventoryBucket[] = ["current", "attention", "archived"];

export function AssetsPage() {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const bucketParam = params.get("bucket") || "current";
  const bucket: InventoryBucket = BUCKETS.includes(bucketParam as InventoryBucket)
    ? (bucketParam as InventoryBucket)
    : "current";
  const [q, setQ] = useState(params.get("q") || "");
  const [runState, setRunState] = useState(params.get("run_state") || "");
  const [protectionDisplay, setProtectionDisplay] = useState(
    params.get("protection_display") || "",
  );
  const [staleOnly, setStaleOnly] = useState(
    params.get("freshness_not_verified") === "true",
  );
  const page = readPage(params);
  const pageSize = readPageSize(params);

  const filterKey = [
    params.get("q"),
    params.get("run_state"),
    params.get("protection_display"),
    params.get("freshness_not_verified"),
    bucket,
  ].join("|");

  useEffect(() => {
    setQ(params.get("q") || "");
    setRunState(params.get("run_state") || "");
    setProtectionDisplay(params.get("protection_display") || "");
    setStaleOnly(params.get("freshness_not_verified") === "true");
    // Sync drafts on back/forward, but not when only page/page_size changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterKey]);

  const query = useMemo(
    () => ({
      q: params.get("q") || undefined,
      bucket,
      run_state: params.get("run_state") || undefined,
      protection_display: params.get("protection_display") || undefined,
      freshness_not_verified:
        params.get("freshness_not_verified") === "true" || undefined,
      limit: pageSize,
      offset: (page - 1) * pageSize,
    }),
    [params, bucket, page, pageSize],
  );
  const agents = useAgents(query);
  const overview = useOverview();
  const scan = useScan();
  const scanRunning = useScanning();
  const scanning = scan.isPending || scanRunning;
  const total = agents.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const currentPage = Math.min(page, pages);
  const counts = overview.data?.agents.bucket_counts;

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
    if (runState) next.set("run_state", runState);
    if (protectionDisplay) next.set("protection_display", protectionDisplay);
    if (staleOnly) next.set("freshness_not_verified", "true");
    if (bucket !== "current") next.set("bucket", bucket);
    setParams(withListParams(next, 1, pageSize));
  };

  const reset = () => {
    setQ("");
    setRunState("");
    setProtectionDisplay("");
    setStaleOnly(false);
    const next = new URLSearchParams();
    if (bucket !== "current") next.set("bucket", bucket);
    setParams(withListParams(next, 1, pageSize));
  };

  const switchBucket = (nextBucket: string) => {
    if (nextBucket === bucket) return;
    const next = new URLSearchParams(params);
    if (nextBucket === "current") next.delete("bucket");
    else next.set("bucket", nextBucket);
    setParams(withListParams(next, 1, pageSize));
  };

  const tabs: TabItem[] = [
    { id: "current", label: "当前资产", count: counts?.current },
    { id: "attention", label: "需关注", count: counts?.attention },
    { id: "archived", label: "已归档", count: counts?.archived },
  ];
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

      <div className="inventory-tabs">
        <Tabs items={tabs} value={bucket} onChange={switchBucket} />
        <span
          className="muted"
          title={
            bucket === "archived"
              ? "已归档资产不计入当前盘点；若后续扫描再次发现，将自动恢复至当前资产。"
              : undefined
          }
        >
          共 {number(total)} 个实体
        </span>
      </div>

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
          <span>运行状态</span>
          <select value={runState} onChange={(event) => setRunState(event.target.value)}>
            <option value="">全部</option>
            <option value="RUNNING">运行中</option>
            <option value="READY">已就绪（未运行）</option>
            <option value="INSTALLED_ONLY">仅安装</option>
            <option value="GONE">已消失</option>
          </select>
        </label>
        <label className="field">
          <span>防护状态</span>
          <select
            value={protectionDisplay}
            onChange={(event) => setProtectionDisplay(event.target.value)}
          >
            <option value="">全部</option>
            <option value="ENFORCED">阻断生效</option>
            <option value="ATTACHED">已挂载待生效</option>
            <option value="MONITOR_ONLY">仅监测</option>
            <option value="UNPROTECTED">未防护</option>
            <option value="ATTACH_FAULT">挂载异常</option>
            <option value="UNKNOWN">无法确认</option>
          </select>
        </label>
        <label className="field checkbox-field" title="筛选本轮扫不全或沿用上次结果的资产">
          <input
            type="checkbox"
            checked={staleOnly}
            onChange={(event) => setStaleOnly(event.target.checked)}
          />
          <span>仅看数据过期或扫不全</span>
        </label>
        <button type="submit" className="btn btn-primary">
          筛选
        </button>
        <button type="button" className="btn btn-ghost" onClick={reset}>
          重置
        </button>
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
                <th>运行状态</th>
                <th>防护状态</th>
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
  const run = RUN_STATE[agent.run_state] || RUN_STATE.UNIDENTIFIED;
  const protection = PROTECTION_DISPLAY[agent.protection_display]
    || PROTECTION_DISPLAY.UNKNOWN;
  const attention: string[] = (agent.attention_reasons || []).map(
    (reason) => ATTENTION_REASON[reason] || reason,
  );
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
        <Tag tone={run.tone}>{runStateLabel(agent)}</Tag>
        {agent.freshness_notice ? (
          <div className="freshness-note">
            {freshnessNoticeText(agent.freshness_notice)}
          </div>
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
