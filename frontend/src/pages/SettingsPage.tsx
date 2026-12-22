import { useEffect, useMemo, useState } from "react";
import { MessagePlugin } from "tdesign-react";
import type {
  MaintenanceResult,
  RetentionPolicy,
  RuntimeSetting,
} from "../api/client";
import {
  useRetention,
  useRunMaintenance,
  useSettings,
  useSystem,
  useUpdateRetention,
  useUpdateSettings,
} from "../api/queries";
import {
  DefaultNote,
  SettingActions,
  SettingNumber,
  SettingRow,
  SettingSelect,
} from "../components/settings";
import {
  ErrorState,
  LoadingBlock,
  PageHeader,
  SectionCard,
  Tag,
} from "../components/ui";
import { time } from "../lib/format";
import { AiBomSettingsCard } from "../features/aibom/AiBomSettingsCard";

function formatBytes(value?: number): string {
  if (!value) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let size = value;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

/** Card → runtime setting keys. Module constants keep the arrays stable. */
const ALERT_KEYS = ["alerts.risk_level"];
const COLLECT_KEYS = [
  "netmon.interval",
  "netmon.suppress_seconds",
  "behavior.suppress_seconds",
];
const OBSERVATION_KEYS = [
  "observations.raw_short_days",
  "observations.summary_long_days",
  "observations.evidence_audit_days",
];

const CHOICE_LABEL: Record<string, string> = {
  medium: "中",
  high: "高",
  critical: "严重",
};

interface SettingMeta {
  label: string;
  hint: string;
  unit?: string;
}

const SETTING_META: Record<string, SettingMeta> = {
  "alerts.risk_level": {
    label: "告警阈值",
    hint: "事件风险等级达到或超过此值时生成告警",
  },
  "netmon.interval": {
    label: "轮询间隔",
    hint: "出站连接的采样周期",
    unit: "秒",
  },
  "netmon.suppress_seconds": {
    label: "连接去重窗口",
    hint: "同一进程访问同一主机，窗口内只记录一次",
    unit: "秒",
  },
  "behavior.suppress_seconds": {
    label: "行为去重窗口",
    hint: "同一进程的相同行为，窗口内只记录一次",
    unit: "秒",
  },
  "observations.raw_short_days": {
    label: "原始观测",
    hint: "采集与探测得到的原始事实",
    unit: "天",
  },
  "observations.summary_long_days": {
    label: "识别汇总",
    hint: "扫描得到的资产识别结果",
    unit: "天",
  },
  "observations.evidence_audit_days": {
    label: "证据审计",
    hint: "Hook 调用与会话证据",
    unit: "天",
  },
};

const SOURCE_META: Record<string, { label: string; hint: string }> = {
  sysmon: { label: "Sysmon", hint: "Windows 系统行为事件" },
  auditd: { label: "auditd", hint: "Linux 审计行为事件" },
  tetragon: { label: "Tetragon", hint: "eBPF 进程/网络事件" },
  poll: { label: "进程采样", hint: "进程表轮询发现的行为" },
  netmon: { label: "出站连接", hint: "出站 LLM 连接观测" },
  native_hook: { label: "Agent Hook", hint: "Agent 原生 Hook 上报的工具调用" },
};

/** Channel order (Windows → Linux → eBPF → sampling → net → hook); sources
 * found on disk but unknown to the console sort after the known ones. */
const SOURCE_ORDER = Object.keys(SOURCE_META);

function orderedSources(names: string[]): string[] {
  const known = SOURCE_ORDER.filter((name) => names.includes(name));
  return [...known, ...names.filter((name) => !SOURCE_ORDER.includes(name)).sort()];
}

function metaFor(key: string): SettingMeta {
  return SETTING_META[key] || { label: key, hint: "" };
}

function defaultText(item: RuntimeSetting, unit?: string): string {
  const value =
    item.kind === "choice"
      ? CHOICE_LABEL[String(item.default)] || String(item.default)
      : String(item.default);
  return `默认 ${value}${unit ? ` ${unit}` : ""}`;
}

function removedTotal(result?: MaintenanceResult): number {
  if (!result) return 0;
  const behavior =
    typeof result.behavior_events === "object"
      ? result.behavior_events?.removed || 0
      : 0;
  const ledger = result.ledger || {};
  return (
    behavior +
    (ledger.observations || 0) +
    (ledger.claim_evidence || 0) +
    (ledger.claims || 0)
  );
}

/**
 * One card of runtime settings. Edits are staged and validated client-side,
 * then saved together — a number typed on the way to another value must
 * never hit the table (saving runs maintenance, which purges).
 */
function RuntimeCard({
  title,
  keys,
  items,
}: {
  title: string;
  keys: string[];
  items: RuntimeSetting[];
}) {
  const update = useUpdateSettings();
  const byKey = useMemo(
    () => new Map(items.map((item) => [item.key, item])),
    [items],
  );
  const signature = JSON.stringify(
    keys.map((key) => byKey.get(key)?.value ?? null),
  );
  const [draft, setDraft] = useState<Record<string, string>>({});

  useEffect(() => {
    setDraft(
      Object.fromEntries(
        keys.map((key) => [key, String(byKey.get(key)?.value ?? "")]),
      ),
    );
    // Only saved-value changes reset the draft: a background refetch that
    // returns the same values must not swallow in-progress typing.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [signature]);

  const dirty = (key: string) => {
    const item = byKey.get(key);
    return item ? (draft[key] ?? "") !== String(item.value) : false;
  };
  const hasChanges = keys.some(dirty);
  const restorable = keys.some((key) => byKey.get(key)?.overridden);

  const restoreDefaults = () => {
    setDraft(
      Object.fromEntries(
        keys.map((key) => [key, String(byKey.get(key)?.default ?? "")]),
      ),
    );
  };

  const save = async () => {
    const values: Record<string, string | number> = {};
    for (const key of keys) {
      const item = byKey.get(key);
      if (!item || !dirty(key)) continue;
      const meta = metaFor(key);
      const raw = (draft[key] ?? "").trim();
      if (item.kind === "choice") {
        values[key] = raw;
        continue;
      }
      const parsed = Number(raw);
      if (raw === "" || !Number.isFinite(parsed)) {
        MessagePlugin.warning(`${meta.label}需要数字`);
        return;
      }
      if (item.kind === "int" && !Number.isInteger(parsed)) {
        MessagePlugin.warning(`${meta.label}需要整数`);
        return;
      }
      if (
        (item.minimum !== null && parsed < item.minimum) ||
        (item.maximum !== null && parsed > item.maximum)
      ) {
        MessagePlugin.warning(
          `${meta.label}需在 ${item.minimum}–${item.maximum} 之间`,
        );
        return;
      }
      values[key] = parsed;
    }
    if (!Object.keys(values).length) return;
    try {
      const result = await update.mutateAsync(values);
      const removed = removedTotal(result.maintenance);
      MessagePlugin.success(
        result.maintenance
          ? removed > 0
            ? `已保存，清理 ${removed} 条`
            : "已保存，维护完成"
          : "已保存",
      );
    } catch (error) {
      MessagePlugin.error((error as Error).message);
    }
  };

  return (
    <SectionCard title={title} className="card-settings">
      {keys.map((key) => {
        const item = byKey.get(key);
        if (!item) return null;
        const meta = metaFor(key);
        const control =
          item.kind === "choice" ? (
            <SettingSelect
              ariaLabel={meta.label}
              value={draft[key] ?? String(item.value)}
              dirty={dirty(key)}
              options={(item.choices || []).map((choice) => ({
                value: choice,
                label: CHOICE_LABEL[choice] || choice,
              }))}
              onChange={(value) =>
                setDraft((current) => ({ ...current, [key]: value }))
              }
            />
          ) : (
            <SettingNumber
              ariaLabel={meta.label}
              value={draft[key] ?? String(item.value)}
              dirty={dirty(key)}
              min={item.minimum}
              max={item.maximum}
              step={item.kind === "float" ? 0.5 : 1}
              unit={meta.unit}
              onChange={(value) =>
                setDraft((current) => ({ ...current, [key]: value }))
              }
            />
          );
        return (
          <SettingRow
            key={key}
            label={meta.label}
            hint={meta.hint}
            control={control}
            status={
              <DefaultNote
                changed={item.overridden}
                text={defaultText(item, meta.unit)}
              />
            }
          />
        );
      })}
      <SettingActions>
        <button
          type="button"
          className="btn btn-primary"
          disabled={!hasChanges || update.isPending}
          onClick={save}
        >
          保存
        </button>
        <button
          type="button"
          className="btn btn-ghost"
          disabled={!restorable || update.isPending}
          onClick={restoreDefaults}
        >
          恢复默认
        </button>
      </SettingActions>
    </SectionCard>
  );
}

function RetentionCard({ data }: { data: RetentionPolicy }) {
  const update = useUpdateRetention();
  const signature = JSON.stringify([data.retention_days, data.sources]);
  const [globalDays, setGlobalDays] = useState(String(data.retention_days));
  const [sourceDays, setSourceDays] = useState<Record<string, string>>(() =>
    Object.fromEntries(
      Object.entries(data.sources).map(([name, value]) => [name, String(value)]),
    ),
  );

  useEffect(() => {
    setGlobalDays(String(data.retention_days));
    setSourceDays(
      Object.fromEntries(
        Object.entries(data.sources).map(([name, value]) => [
          name,
          String(value),
        ]),
      ),
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [signature]);

  const sourceDefault = (name: string) =>
    data.source_defaults[name] ?? data.default_days;
  const sourceNames = orderedSources(Object.keys(data.sources));
  const globalDirty = globalDays !== String(data.retention_days);
  const dirtySources = sourceNames.filter(
    (name) => (sourceDays[name] ?? "") !== String(data.sources[name]),
  );
  const hasChanges = globalDirty || dirtySources.length > 0;
  const restorable =
    data.retention_days !== data.default_days ||
    sourceNames.some((name) => data.sources[name] !== sourceDefault(name));

  const restoreDefaults = () => {
    setGlobalDays(String(data.default_days));
    setSourceDays(
      Object.fromEntries(
        sourceNames.map((name) => [name, String(sourceDefault(name))]),
      ),
    );
  };

  const save = async () => {
    const globalValue = Number.parseInt(globalDays, 10);
    if (Number.isNaN(globalValue) || globalValue < 0 || globalValue > 3650) {
      MessagePlugin.warning("全局默认需在 0–3650 天之间");
      return;
    }
    const sources: Record<string, number> = {};
    for (const name of sourceNames) {
      const parsed = Number.parseInt(sourceDays[name] ?? "", 10);
      if (Number.isNaN(parsed) || parsed < 0 || parsed > 3650) {
        MessagePlugin.warning(`${name} 需在 0–3650 天之间`);
        return;
      }
      sources[name] = parsed;
    }
    try {
      const result = await update.mutateAsync({
        retention_days: globalValue,
        sources,
      });
      MessagePlugin.success(
        result.maintenance?.skipped
          ? "已保存，维护正在进行中"
          : result.purged > 0
            ? `已保存，清理 ${result.purged} 条`
            : "已保存",
      );
    } catch (error) {
      MessagePlugin.error((error as Error).message);
    }
  };

  return (
    <SectionCard title="行为事件保留" className="card-settings">
      <SettingRow
        label="全局默认"
        hint="未单独列出的来源沿用此值；0 停用自动清理"
        control={
          <SettingNumber
            ariaLabel="全局默认"
            value={globalDays}
            dirty={globalDirty}
            min={0}
            max={3650}
            unit="天"
            onChange={setGlobalDays}
          />
        }
        status={
          <DefaultNote
            changed={data.retention_days !== data.default_days}
            text={`默认 ${data.default_days} 天`}
          />
        }
      />
      {sourceNames.map((name) => {
        const meta = SOURCE_META[name] || { label: name, hint: "" };
        return (
          <SettingRow
            key={name}
            label={meta.label}
            hint={meta.hint}
            control={
              <SettingNumber
                ariaLabel={meta.label}
                value={sourceDays[name] ?? ""}
                dirty={(sourceDays[name] ?? "") !== String(data.sources[name])}
                min={0}
                max={3650}
                unit="天"
                onChange={(value) =>
                  setSourceDays((current) => ({ ...current, [name]: value }))
                }
              />
            }
            status={
              <DefaultNote
                changed={data.sources[name] !== sourceDefault(name)}
                text={`出厂 ${sourceDefault(name)} 天`}
              />
            }
          />
        );
      })}
      <SettingActions>
        <button
          type="button"
          className="btn btn-primary"
          disabled={!hasChanges || update.isPending}
          onClick={save}
        >
          保存
        </button>
        <button
          type="button"
          className="btn btn-ghost"
          disabled={!restorable || update.isPending}
          onClick={restoreDefaults}
        >
          恢复默认
        </button>
      </SettingActions>
    </SectionCard>
  );
}

export function SettingsPage() {
  const system = useSystem();
  const settings = useSettings();
  const retention = useRetention();
  const runMaintenance = useRunMaintenance();

  const maintainNow = async () => {
    try {
      const result = await runMaintenance.mutateAsync();
      const removed = removedTotal(result);
      MessagePlugin.success(
        result.skipped
          ? "维护正在进行中"
          : removed > 0
            ? `维护完成，清理 ${removed} 条`
            : "维护完成",
      );
    } catch (error) {
      MessagePlugin.error((error as Error).message);
    }
  };

  if (settings.isLoading || retention.isLoading) {
    return <LoadingBlock label="读取设置…" />;
  }
  if (settings.isError || retention.isError) {
    return (
      <ErrorState
        message={((settings.error || retention.error) as Error).message}
        onRetry={() => {
          settings.refetch();
          retention.refetch();
        }}
      />
    );
  }

  const items = settings.data?.items || [];
  const database = system.data?.database;

  return (
    <div className="page">
      <PageHeader
        eyebrow="治理 / 系统设置"
        title="系统设置"
        actions={
          system.data ? (
            <Tag tone="info" dot={false}>
              {system.data.version}
            </Tag>
          ) : undefined
        }
      />
      <div className="settings">
        <RuntimeCard title="告警" keys={ALERT_KEYS} items={items} />
        <RuntimeCard title="采集" keys={COLLECT_KEYS} items={items} />
        {retention.data ? <RetentionCard data={retention.data} /> : null}
        <RuntimeCard
          title="观测数据保留"
          keys={OBSERVATION_KEYS}
          items={items}
        />
        <AiBomSettingsCard />
        <SectionCard title="存储维护" className="card-settings">
          <SettingRow
            label="立即清理"
            hint="聚合回填、按保留策略清理并回收空间"
            control={
              <button
                type="button"
                className="btn btn-primary"
                disabled={runMaintenance.isPending}
                onClick={maintainNow}
              >
                立即清理
              </button>
            }
            status={
              <span className="setting-default">
                数据库 {formatBytes(database?.size_bytes)} · 上次清理{" "}
                {time(database?.last_maintenance_at)}
                {database?.last_purge_count !== undefined
                  ? `（${database.last_purge_count} 条）`
                  : ""}
              </span>
            }
          />
        </SectionCard>
      </div>
    </div>
  );
}
