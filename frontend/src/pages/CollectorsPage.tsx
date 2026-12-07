import { useEffect, useState } from "react";
import { DialogPlugin, MessagePlugin } from "tdesign-react";
import { CloseIcon, PlayCircleIcon, RefreshIcon, ServerIcon } from "tdesign-icons-react";
import { useChannelControl, useHookInstall, useHookPlan, useHookUninstall, useHooks, useTelemetry } from "../api/queries";
import type { ChannelView, HookInstallation, HookPlanResponse } from "../api/types";
import {
  EmptyState,
  ErrorState,
  HintLabel,
  LoadingBlock,
  PageHeader,
  SectionCard,
  Tag,
} from "../components/ui";
import { CHANNEL_STATE, HEALTH_STATE, shortPath, time } from "../lib/format";

const INSTALL_STATE: Record<string, { label: string; tone: string }> = {
  INSTALLED: { label: "已安装", tone: "success" },
  PARTIAL: { label: "部分接入", tone: "warning" },
  CONFLICT: { label: "配置冲突", tone: "danger" },
  NOT_INSTALLED: { label: "未安装", tone: "neutral" },
  UNSUPPORTED: { label: "不支持", tone: "neutral" },
  UNKNOWN: { label: "未探测", tone: "neutral" },
};

const INSTALL_HINTS: Record<string, string> = {
  INSTALLED: "本工具的 Hook 条目已写入，配置完整",
  PARTIAL: "配置存在但事件条目不完整",
  CONFLICT: "配置文件无法解析，或被其他条目占用",
  NOT_INSTALLED: "尚未写入本工具的 Hook 配置",
  UNSUPPORTED: "该 Agent 不支持原生 Hook 接入",
  UNKNOWN: "尚未取得 Hook 安装状态",
};

const CHANNEL_HINTS: Record<string, string> = {
  sysmon: "Windows 系统行为事件：进程创建、文件与网络访问",
  tetragon: "Linux eBPF 进程与网络事件，需要 root 权限",
  auditd: "Linux 审计日志中的系统调用与命令执行",
  poll: "定时轮询进程表，记录进程启动与存活",
  netmon: "观察 Agent 的出站模型/API 连接",
};

function hookHint(hook: HookInstallation): string {
  const events = (hook.events || []).join("、");
  const note = hook.notes[0] || "";
  return `在 ${shortPath(hook.config_path)} 写入 Hook 配置${
    events ? `，监听 ${events}` : ""
  }。${note}`;
}

export function CollectorsPage() {
  const telemetry = useTelemetry();
  const hooks = useHooks();
  const plan = useHookPlan();
  const install = useHookInstall();
  const uninstall = useHookUninstall();
  const control = useChannelControl();
  const [preview, setPreview] = useState<HookPlanResponse | null>(null);
  const [previewMode, setPreviewMode] = useState<"install" | "uninstall">("install");
  const [starting, setStarting] = useState<string | null>(null);

  const health = telemetry.data?.health;
  const healthSpec = HEALTH_STATE[health?.state || "UNKNOWN"];

  const activeBehavior = (telemetry.data?.channels || []).find(
    (channel) => channel.control === "behavior" && channel.state === "RUNNING",
  );

  // The collector publishes its status a moment after the spawn returns;
  // keep the card in "启动中" until telemetry reports it RUNNING.
  useEffect(() => {
    if (!starting) return;
    const channel = (telemetry.data?.channels || []).find(
      (item) => item.id === starting,
    );
    if (channel?.state === "RUNNING") setStarting(null);
  }, [telemetry.data, starting]);

  useEffect(() => {
    if (!starting) return;
    const timer = window.setTimeout(() => setStarting(null), 30_000);
    return () => window.clearTimeout(timer);
  }, [starting]);

  const startChannel = (channel: ChannelView) => {
    const controlKind = channel.control as "monitor" | "behavior";
    const doStart = () => {
      setStarting(channel.id);
      control.mutate(
        { control: controlKind, id: channel.id, action: "start" },
        {
          onSuccess: () => {
            MessagePlugin.success(
              activeBehavior && activeBehavior.id !== channel.id && controlKind === "behavior"
                ? `正在切换至 ${channel.name}`
                : `${channel.name} 启动中`,
            );
            // The child writes its status shortly after spawn; refetch once
            // instead of waiting for the 15s telemetry poll.
            window.setTimeout(() => telemetry.refetch(), 1500);
          },
          onError: (error) => {
            setStarting(null);
            MessagePlugin.error((error as Error).message);
          },
        },
      );
    };
    if (controlKind === "behavior" && activeBehavior && activeBehavior.id !== channel.id) {
      const dialog = DialogPlugin.confirm({
        header: "切换行为通道",
        body: `行为通道同时只能运行一个：启动 ${channel.name} 将先停止 ${activeBehavior.name}。`,
        confirmBtn: "切换",
        cancelBtn: "取消",
        onConfirm: () => {
          dialog.hide();
          doStart();
        },
        onCancel: () => dialog.hide(),
        onClose: () => dialog.hide(),
      });
      return;
    }
    doStart();
  };

  const stopChannel = (channel: ChannelView) => {
    control.mutate(
      { control: channel.control as "monitor" | "behavior", id: channel.id, action: "stop" },
      {
        onSuccess: () => MessagePlugin.success("已停止"),
        onError: (error) => MessagePlugin.error((error as Error).message),
      },
    );
  };

  const showPlan = async (hook: HookInstallation) => {
    try {
      const result = await plan.mutateAsync(hook.agent_type);
      setPreviewMode("install");
      setPreview(result);
    } catch (error) {
      MessagePlugin.error((error as Error).message);
    }
  };

  const applyInstall = (hook: HookInstallation) => {
    const dialog = DialogPlugin.confirm({
      header: "确认安装 Hook",
      body: `将向 ${hook.config_path} 写入 Agent Detector 条目，并在写入前备份。是否继续？`,
      confirmBtn: "安装",
      cancelBtn: "取消",
      onConfirm: async () => {
        try {
          const result = await install.mutateAsync({ agentType: hook.agent_type, apply: true });
          setPreviewMode("install");
          setPreview(result);
          MessagePlugin.success(result.written ? "Hook 已安装" : "配置没有变化，未写入");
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

  const applyUninstall = (hook: HookInstallation) => {
    const dialog = DialogPlugin.confirm({
      header: "确认卸载 Hook",
      theme: "warning",
      body: hook.entries
        ? `将从 ${hook.config_path} 移除 Agent Detector 写入的 ${hook.entries} 个条目，写入前先备份。是否继续？`
        : `没有检测到 Agent Detector 写入的条目，卸载不会修改 ${hook.config_path}。是否继续？`,
      confirmBtn: "卸载",
      cancelBtn: "取消",
      onConfirm: async () => {
        try {
          const result = await uninstall.mutateAsync({ agentType: hook.agent_type, apply: true });
          setPreviewMode("uninstall");
          setPreview(result);
          MessagePlugin.success(
            result.written
              ? `Hook 已卸载（移除 ${result.removed ?? 0} 个条目）`
              : "没有本工具写入的条目，未修改配置",
          );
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

  if (telemetry.isLoading || hooks.isLoading) return <LoadingBlock label="读取采集状态…" />;
  if (telemetry.isError || hooks.isError) {
    return (
      <ErrorState
        message={((telemetry.error || hooks.error) as Error).message}
        onRetry={() => {
          telemetry.refetch();
          hooks.refetch();
        }}
      />
    );
  }

  return (
    <div className="page">
      <PageHeader
        eyebrow="治理 / 采集管理"
        title="采集管理"
        actions={
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => {
              telemetry.refetch();
              hooks.refetch();
            }}
          >
            <RefreshIcon size="16px" /> 刷新
          </button>
        }
      />

      <div className={`health-banner health-banner-${healthSpec.tone}`}>
        <span className="health-banner-icon">
          <ServerIcon size="20px" />
        </span>
        <div>
          <HintLabel
            label={<strong>{healthSpec.label}</strong>}
            hint="采集健康状态由行为通道和出站连接观察共同决定"
          />
          <span>{health?.basis?.join("；") || "尚未读取到采集状态"}</span>
        </div>
        <span
          className="muted"
          title="最近一次收到行为事件的本地时间"
        >
          最近事件 {time(health?.last_event_at)}
          {health?.last_event_age_seconds
            ? ` · ${health.last_event_age_seconds}s 前`
            : ""}
        </span>
      </div>

      <SectionCard
        title="行为通道"
        hint="同一时刻只能运行一个行为采集通道；出站连接观察可独立运行"
        className="card-settings"
      >
        {telemetry.data?.channels.length ? (
          <div className="collector-list">
            {telemetry.data.channels.map((channel) => {
              const isStarting = starting === channel.id && channel.state !== "RUNNING";
              const spec = CHANNEL_STATE[isStarting ? "STARTING" : channel.state]
                || CHANNEL_STATE.UNKNOWN;
              return (
                <div className="collector-row" key={channel.id}>
                  <div className="collector-main">
                    <HintLabel
                      label={channel.name}
                      hint={CHANNEL_HINTS[channel.id] || channel.detail}
                    />
                    <span className="collector-sub mono">
                      {channel.id} · {channel.platform}
                    </span>
                  </div>
                  <div className="collector-state">
                    <Tag tone={spec.tone} title={channel.reason || channel.detail}>
                      {spec.label}
                    </Tag>
                  </div>
                  <div className="collector-detail" title={channel.detail}>
                    {channel.detail}
                  </div>
                  <div className="collector-actions">
                    {channel.control ? (
                      <button
                        type="button"
                        className="link-button"
                        disabled={control.isPending || starting !== null}
                        title={
                          isStarting
                            ? "正在等待通道就绪"
                            : channel.state === "RUNNING"
                              ? "停止该采集通道"
                              : "启动该采集通道"
                        }
                        onClick={() =>
                          channel.state === "RUNNING"
                            ? stopChannel(channel)
                            : startChannel(channel)
                        }
                      >
                        {isStarting
                          ? "启动中"
                          : channel.state === "RUNNING"
                            ? "停止"
                            : "启动"}
                      </button>
                    ) : (
                      <span className="muted">—</span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <EmptyState title="没有通道数据" />
        )}
      </SectionCard>

      <SectionCard
        title="Hook 管理"
        hint="为 Agent 安装原生 Hook，在工具调用执行前由 Agent Detector 判定放行或阻断"
        className="card-settings"
      >
        {hooks.data?.items.length ? (
          <div className="collector-list">
            {hooks.data.items.map((hook) => {
              const spec = INSTALL_STATE[hook.state] || INSTALL_STATE.UNKNOWN;
              return (
                <div className="collector-row" key={hook.agent_type}>
                  <div className="collector-main">
                    <HintLabel
                      label={hook.display_name}
                      hint={hookHint(hook)}
                    />
                    <span className="collector-sub mono">{hook.agent_type}</span>
                  </div>
                  <div className="collector-state">
                    <Tag tone={spec.tone} title={INSTALL_HINTS[hook.state]}>
                      {spec.label}
                    </Tag>
                    <Tag
                      tone={hook.schema_verified ? "success" : "warning"}
                      title={
                        hook.schema_verified
                          ? "Hook Schema 已按本机版本核对"
                          : "Hook Schema 尚未按本机版本核对"
                      }
                    >
                      {hook.schema_verified ? "已验证" : "待验证"}
                    </Tag>
                    <span
                      className="collector-sub"
                      title="本工具写入的 Hook 条目数量"
                    >
                      条目 {hook.entries}
                    </span>
                  </div>
                  <div
                    className="collector-detail mono"
                    title={hook.config_path}
                  >
                    {shortPath(hook.config_path)}
                  </div>
                  <div className="collector-actions">
                    <button
                      type="button"
                      className="link-button"
                      title="预览将写入的 Hook 配置，不修改文件"
                      onClick={() => showPlan(hook)}
                    >
                      预览
                    </button>
                    <button
                      type="button"
                      className="link-button"
                      title="写入 Hook 配置，写入前先备份"
                      onClick={() => applyInstall(hook)}
                    >
                      安装
                    </button>
                    <button
                      type="button"
                      className="link-button link-button-danger"
                      title="移除本工具写入的 Hook 条目"
                      onClick={() => applyUninstall(hook)}
                    >
                      卸载
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <EmptyState
            icon={<PlayCircleIcon size="28px" />}
            title="没有可用的 Hook 适配器"
          />
        )}
      </SectionCard>

      {preview ? (
        <div className="drawer-layer" role="dialog" aria-modal="true">
          <button type="button" className="drawer-backdrop" aria-label="关闭" onClick={() => setPreview(null)} />
          <aside className="drawer">
            <header className="drawer-head">
              <div>
                <div className="eyebrow">
                  {previewMode === "uninstall" ? "Hook 卸载结果" : "Hook 配置预览"}
                </div>
                <h2>{preview.agent_type}</h2>
                <div className="secondary-line mono">{preview.config_path}</div>
              </div>
              <button type="button" className="icon-button" onClick={() => setPreview(null)} aria-label="关闭">
                <CloseIcon size="18px" />
              </button>
            </header>
            <div className="drawer-body">
              <div className="drawer-tags">
                <Tag tone={preview.written ? "success" : "info"}>
                  {previewMode === "uninstall"
                    ? preview.written
                      ? "已卸载"
                      : "未修改"
                    : preview.written
                      ? "已写入"
                      : "仅预览"}
                </Tag>
                <Tag tone={preview.changed ? "warning" : "neutral"}>
                  {preview.changed ? "有变更" : "无变更"}
                </Tag>
                {previewMode === "uninstall" && preview.removed !== undefined ? (
                  <Tag tone="warning">移除 {preview.removed} 个条目</Tag>
                ) : null}
                {preview.backup ? <Tag tone="neutral">已备份</Tag> : null}
              </div>
              {preview.command ? <p className="note-text mono">{preview.command}</p> : null}
              {preview.backup ? (
                <p className="note-text">备份文件：{preview.backup}</p>
              ) : null}
              <h3>{previewMode === "uninstall" ? "剩余配置" : "合并后的配置"}</h3>
              <pre className="code-block">{JSON.stringify(preview.merged, null, 2)}</pre>
            </div>
            <footer className="drawer-foot">
              <span className="muted">{time(new Date().toISOString())}</span>
              <button type="button" className="btn btn-secondary" onClick={() => setPreview(null)}>
                关闭
              </button>
            </footer>
          </aside>
        </div>
      ) : null}
    </div>
  );
}