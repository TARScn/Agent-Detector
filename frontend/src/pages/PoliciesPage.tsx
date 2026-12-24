import { useState } from "react";
import { MessagePlugin, Switch } from "tdesign-react";
import { CloseIcon, DeleteIcon, LockOnIcon, RefreshIcon } from "tdesign-icons-react";
import { usePolicies, useReloadPolicies, useUpdatePolicy } from "../api/queries";
import type { PolicyConditions, PolicyView } from "../api/types";
import {
  EmptyState,
  ErrorState,
  HintLabel,
  KeyValue,
  LoadingBlock,
  PageHeader,
  Tag,
} from "../components/ui";
import { DECISION, RISK, number, time } from "../lib/format";

type ListConditionKey = Exclude<keyof PolicyConditions, "outside_cwd">;

const CONDITION_FIELDS: { key: ListConditionKey; label: string; hint: string }[] = [
  { key: "agent_types", label: "Agent 类型", hint: "命中其中任一 Agent 类型，不区分大小写" },
  { key: "tools", label: "工具名", hint: "命中其中任一工具名，不区分大小写" },
  { key: "tool_args", label: "工具参数", hint: "调用参数包含其中任一字段" },
  { key: "command_patterns", label: "命令正则", hint: "命令行匹配其中任一正则，不区分大小写" },
  { key: "text_patterns", label: "文本正则", hint: "调用文本匹配其中任一正则，不区分大小写" },
  { key: "path_patterns", label: "路径模式", hint: "调用涉及的路径匹配其中任一模式，支持 * 与 **" },
  { key: "command_contains", label: "命令包含", hint: "命令行包含其中任一子串" },
  { key: "command_not_contains", label: "命令不包含", hint: "命令行不包含任一子串" },
  { key: "cwd_patterns", label: "工作目录模式", hint: "会话工作目录匹配其中任一模式" },
];

const FIELD_BY_KEY = Object.fromEntries(
  CONDITION_FIELDS.map((field) => [field.key, field]),
) as Record<ListConditionKey, (typeof CONDITION_FIELDS)[number]>;

interface ConditionRow {
  key: ListConditionKey;
  value: string;
}

function rowsFromConditions(conditions: PolicyConditions): ConditionRow[] {
  const rows: ConditionRow[] = [];
  for (const field of CONDITION_FIELDS) {
    const value = conditions[field.key];
    if (Array.isArray(value) && value.length) {
      rows.push({ key: field.key, value: value.join("\n") });
    }
  }
  return rows;
}

function conditionsFromRows(rows: ConditionRow[], outsideCwd: boolean): PolicyConditions {
  const conditions: PolicyConditions = {};
  for (const row of rows) {
    const items = row.value
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    if (items.length) conditions[row.key] = items;
  }
  if (outsideCwd) conditions.outside_cwd = true;
  return conditions;
}

export function PoliciesPage() {
  const policies = usePolicies();
  const update = useUpdatePolicy();
  const reload = useReloadPolicies();
  const [selected, setSelected] = useState<PolicyView | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [decision, setDecision] = useState("");
  const [rows, setRows] = useState<ConditionRow[]>([]);
  const [outsideCwd, setOutsideCwd] = useState(false);

  const open = (policy: PolicyView) => {
    setSelected(policy);
    setEnabled(policy.enabled);
    setDecision(policy.decision);
    setRows(rowsFromConditions(policy.conditions || {}));
    setOutsideCwd(Boolean(policy.conditions?.outside_cwd));
  };

  const addCondition = (key: string) => {
    if (!key) return;
    if (key === "outside_cwd") {
      setOutsideCwd(true);
      return;
    }
    setRows((current) => [...current, { key: key as ListConditionKey, value: "" }]);
  };

  const removeCondition = (key: ListConditionKey) => {
    setRows((current) => current.filter((row) => row.key !== key));
  };

  const updateCondition = (key: ListConditionKey, value: string) => {
    setRows((current) =>
      current.map((row) => (row.key === key ? { ...row, value } : row)),
    );
  };

  const save = async () => {
    if (!selected) return;
    const conditions = conditionsFromRows(rows, outsideCwd);
    if (!Object.keys(conditions).length) {
      MessagePlugin.error("匹配条件不能为空");
      return;
    }
    try {
      await update.mutateAsync({
        id: selected.policy_id,
        patch: { enabled, decision, conditions },
      });
      MessagePlugin.success("策略已更新");
      setSelected(null);
    } catch (error) {
      MessagePlugin.error((error as Error).message);
    }
  };

  const reloadRules = async () => {
    try {
      await reload.mutateAsync();
      MessagePlugin.success("策略已重新加载");
    } catch (error) {
      MessagePlugin.error((error as Error).message);
    }
  };

  return (
    <div className="page">
      <PageHeader
        eyebrow="治理 / 安全策略"
        title="安全策略"
        actions={
          <button
            type="button"
            className="btn btn-secondary"
            onClick={reloadRules}
            disabled={reload.isPending}
          >
            <RefreshIcon size="16px" /> 重新加载
          </button>
        }
      />

      <div className="policy-summary">
        <span>
          共 <b>{number(policies.data?.total || 0)}</b> 条规则
        </span>
        <span>
          决策引擎 <b>{policies.data?.decision_engine || "deterministic"}</b>
        </span>
        <span>
          失败模式 <b>{policies.data?.failure_mode || "—"}</b>
        </span>
        {policies.data?.status?.errors &&
        Array.isArray(policies.data.status.errors) &&
        policies.data.status.errors.length ? (
          <Tag tone="danger">规则加载有错误</Tag>
        ) : (
          <Tag tone="success">规则已加载</Tag>
        )}
      </div>

      {policies.isLoading ? (
        <LoadingBlock label="读取策略…" />
      ) : policies.isError ? (
        <ErrorState message={(policies.error as Error).message} onRetry={() => policies.refetch()} />
      ) : policies.data?.items.length ? (
        <section className="card card-flush">
          <table className="data-table">
            <thead>
              <tr>
                <th>策略</th>
                <th>决策</th>
                <th>风险</th>
                <th>启用</th>
                <th>更新时间</th>
              </tr>
            </thead>
            <tbody>
              {policies.data.items.map((policy) => {
                const decisionSpec = DECISION[policy.decision] || DECISION.audit;
                const riskSpec = RISK[policy.risk_level] || RISK.medium;
                return (
                  <tr key={policy.policy_id} className="clickable" onClick={() => open(policy)}>
                    <td>
                      <div className="primary-cell">{policy.name}</div>
                      <div className="secondary-line mono">{policy.policy_id}</div>
                    </td>
                    <td>
                      <Tag tone={decisionSpec.tone}>{decisionSpec.label}</Tag>
                    </td>
                    <td>
                      <Tag tone={riskSpec.tone}>{riskSpec.label}</Tag>
                    </td>
                    <td>
                      <Tag tone={policy.enabled ? "success" : "neutral"}>
                        {policy.enabled ? "启用" : "停用"}
                      </Tag>
                    </td>
                    <td className="muted">{time(policy.updated_at)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
      ) : (
        <EmptyState icon={<LockOnIcon size="28px" />} title="暂无策略" />
      )}

      {selected ? (
        <div className="drawer-layer" role="dialog" aria-modal="true">
          <button type="button" className="drawer-backdrop" aria-label="关闭" onClick={() => setSelected(null)} />
          <aside className="drawer">
            <header className="drawer-head">
              <div>
                <div className="eyebrow">策略</div>
                <h2>{selected.name}</h2>
                <div className="secondary-line mono">{selected.policy_id}</div>
              </div>
              <button type="button" className="icon-button" onClick={() => setSelected(null)} aria-label="关闭">
                <CloseIcon size="18px" />
              </button>
            </header>
            <div className="drawer-body">
              <KeyValue
                columns={1}
                items={[
                  { label: "作用域", value: selected.scope },
                  { label: "风险", value: (RISK[selected.risk_level] || RISK.medium).label },
                  { label: "说明", value: selected.reason || "—" },
                  { label: "更新时间", value: time(selected.updated_at) },
                ]}
              />
              <h3>状态</h3>
              <div className="policy-toggle-row">
                <HintLabel label="启用" hint="停用后该规则不参与匹配" />
                <Switch
                  value={enabled}
                  onChange={(value) => setEnabled(Boolean(value))}
                  aria-label="启用策略"
                />
              </div>
              <h3>决策</h3>
              <select
                className="text-select"
                value={decision}
                onChange={(event) => setDecision(event.target.value)}
              >
                <option value="allow">放行</option>
                <option value="ask">需确认</option>
                <option value="deny">阻断</option>
                <option value="audit">仅审计</option>
              </select>
              <h3>匹配条件</h3>
              <div className="condition-editor">
                {rows.map((row) => {
                  const field = FIELD_BY_KEY[row.key];
                  return (
                    <div className="condition-row" key={row.key}>
                      <div className="condition-row-head">
                        <HintLabel label={field.label} hint={field.hint} />
                        <button
                          type="button"
                          className="condition-remove"
                          aria-label={`删除${field.label}`}
                          onClick={() => removeCondition(row.key)}
                        >
                          <DeleteIcon size="14px" />
                        </button>
                      </div>
                      <textarea
                        rows={3}
                        value={row.value}
                        spellCheck={false}
                        aria-label={field.label}
                        onChange={(event) => updateCondition(row.key, event.target.value)}
                      />
                    </div>
                  );
                })}
                {outsideCwd ? (
                  <div className="condition-row condition-row-inline">
                    <HintLabel
                      label="工作目录之外"
                      hint="调用提到的所有路径都在会话工作目录之外时命中；无法判定时不命中"
                    />
                    <div className="condition-row-tail">
                      <Switch
                        value={outsideCwd}
                        onChange={(value) => setOutsideCwd(Boolean(value))}
                        aria-label="工作目录之外"
                      />
                      <button
                        type="button"
                        className="condition-remove"
                        aria-label="删除工作目录之外"
                        onClick={() => setOutsideCwd(false)}
                      >
                        <DeleteIcon size="14px" />
                      </button>
                    </div>
                  </div>
                ) : null}
                <div className="condition-add-row">
                  <select
                    className="condition-add"
                    value=""
                    aria-label="添加条件"
                    onChange={(event) => addCondition(event.target.value)}
                  >
                    <option value="">添加条件</option>
                    {CONDITION_FIELDS.filter(
                      (field) => !rows.some((row) => row.key === field.key),
                    ).map((field) => (
                      <option key={field.key} value={field.key}>
                        {field.label}
                      </option>
                    ))}
                    {!outsideCwd ? <option value="outside_cwd">工作目录之外</option> : null}
                  </select>
                </div>
              </div>
            </div>
            <footer className="drawer-foot">
              <div className="drawer-actions">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={update.isPending}
                  onClick={() => void save()}
                >
                  保存
                </button>
              </div>
            </footer>
          </aside>
        </div>
      ) : null}
    </div>
  );
}
