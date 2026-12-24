"""CLI: scan / agents / events / collect / policy / hooks / serve.

Every command here shares the engine with the console (design section 1.3) — no
CLI-only behaviour. Commands never elevate privileges, and the hook installer
writes nothing unless ``--apply`` is given explicitly.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from sqlalchemy.orm import Session

from agent_detector import __version__
from agent_detector.infra.config import DB_PATH
from agent_detector.application.workflows.scan.runner import run_scan
from agent_detector.infra.db.engine import make_engine
from agent_detector.infra.db.repositories import (AlertRepository, BehaviorEventRepository,
                                    EntityRepository, ScanRepository)

EXIT_OK, EXIT_USAGE, EXIT_ERROR = 0, 2, 3


def main(argv=None, *, app_factory=None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-detector",
        description="本机 AI Agent 资产发现、行为监测与执行前拦截（V0.2）")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--db", type=Path, default=None,
                        help=f"SQLite 数据库路径（默认 {DB_PATH}）")
    commands = parser.add_subparsers(dest="command", required=True)

    serve = commands.add_parser("serve", help="启动本地控制台与 Hook 决策服务")
    serve.add_argument("--host", default=None)
    serve.add_argument("--port", type=int, default=None)

    scan = commands.add_parser("scan", help="执行一次资产扫描")
    scan.add_argument("--active", action="store_true", help="同时探测本机 HTTP 监听端口")
    scan.add_argument("--no-docker", action="store_true",
                      help="跳过 Docker 容器发现（默认自动探测本机 daemon，只读 API）")
    scan.add_argument("--json", action="store_true", help="输出原始 JSON")

    assets = commands.add_parser("assets", help="组件资产（含 MCP / 模型服务）")
    assets.add_argument("--scan-id", type=int, default=None)

    agents = commands.add_parser("agents", help="Agent 资产、实例与会话")
    agents_commands = agents.add_subparsers(dest="agents_command", required=True)
    agents_commands.add_parser("list", help="列出 Agent 资产与保护状态")
    agent_show = agents_commands.add_parser("show", help="查看单个 Agent 详情")
    agent_show.add_argument("asset_id")

    events = commands.add_parser("events", help="查看行为事件")
    events.add_argument("--limit", type=int, default=40)
    events.add_argument("--source", default=None,
                        help="native_hook | sysmon | auditd | poll | netmon")
    events.add_argument("--agent", default=None, help="按 Agent 名称过滤")
    events.add_argument("--event-type", default=None, help="如 proc.exec / tool_call")
    events.add_argument("--risk", default=None, help="low | medium | high | critical")
    events.add_argument("--json", action="store_true")

    alerts = commands.add_parser("alerts", help="查看安全告警")
    alerts.add_argument("--limit", type=int, default=20)
    alerts.add_argument("--status", default=None, help="open | acknowledged | resolved")

    monitor = commands.add_parser(
        "monitor", help="观察本机进程的 LLM API 调用（零合作，连接级）")
    monitor.add_argument("--duration", type=float, default=60.0)
    monitor.add_argument("--interval", type=float, default=None)

    collect = commands.add_parser("collect", help="采集系统行为事实")
    collect.add_argument("--mode", choices=["sysmon", "auditd", "tetragon", "poll"],
                         default=None,
                         help="默认：Windows 有 Sysmon 用 sysmon，Linux 有 Tetragon "
                              "导出用 tetragon，其次 auditd，否则 poll")
    collect.add_argument("--log", type=Path, default=None,
                         help="日志路径（auditd 日志或 Tetragon JSON 导出文件）")
    collect.add_argument("--duration", type=float, default=60.0)
    collect.add_argument("--interval", type=float, default=None)
    collect.add_argument("--from-start", action="store_true", help="从日志开头开始处理")

    replay = commands.add_parser("replay", help="离线回放一份采集日志（任意平台）")
    replay.add_argument("log", type=Path)
    replay.add_argument("--format", choices=["auditd", "tetragon"], default="auditd",
                        help="日志格式：auditd 文本（默认）或 Tetragon JSON 行")
    replay.add_argument("--json", action="store_true")

    analyze = commands.add_parser(
        "behavior-analyze",
        help="回填行为语义并重建行为链（仅读取留存的原始事件）")
    analyze.add_argument("--entity", default=None, help="只重建指定 Agent")
    analyze.add_argument("--skip-backfill", action="store_true",
                         help="不重新分类历史事件")
    analyze.add_argument("--json", action="store_true", help="输出原始 JSON")

    commands.add_parser("channels", help="查看各采集通道可用状态")

    audit_rules = commands.add_parser("audit-rules", help="打印 auditd 规则与安装命令")
    audit_rules.add_argument("--watch-dir", action="append", default=[])
    audit_rules.add_argument("--read-dir", action="append", default=[])
    audit_rules.add_argument("--uid-min", type=int, default=1000)
    audit_rules.add_argument("--no-net", action="store_true")
    audit_rules.add_argument("--kill", action="store_true")
    audit_rules.add_argument("--persistent", action="store_true")

    tetragon = commands.add_parser("tetragon", help="Tetragon 通道状态与部署命令")
    tetragon.add_argument("--log", type=Path, default=None,
                          help="JSON 导出文件路径（默认 /var/log/tetragon/events.json）")

    policy = commands.add_parser("policy", help="策略规则与决策自检")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    policy_commands.add_parser("list", help="列出策略规则")
    policy_test = policy_commands.add_parser(
        "test", help="对一条工具调用做一次真实策略判断")
    policy_test.add_argument("--agent", default="claude_code")
    policy_test.add_argument("--tool", default="Bash")
    # dest is renamed: argparse would otherwise overwrite the top-level
    # `command` attribute that selects the subcommand.
    policy_test.add_argument("--command", dest="shell_command", default=None,
                             help="shell 命令")
    policy_test.add_argument("--path", default=None, help="文件路径（Write/Read 类工具）")
    policy_test.add_argument("--cwd", default=None)
    policy_test.add_argument("--json", action="store_true")

    hooks = commands.add_parser("hooks", help="Agent Hook 安装与状态")
    hook_commands = hooks.add_subparsers(dest="hooks_command", required=True)
    hook_commands.add_parser("status", help="列出各 Agent 的 Hook 配置状态")
    for name, help_text in (("plan", "预览将要写入的 Hook 配置（不写文件）"),
                            ("install", "把 Hook 写入 Agent 配置（默认 dry-run）"),
                            ("uninstall", "移除本工具写入的 Hook 条目")):
        hook_command = hook_commands.add_parser(name, help=help_text)
        hook_command.add_argument("agent", nargs="?", default=None,
                                  help="claude_code | codex_cli | cursor（省略则全部）")
        hook_command.add_argument("--apply", action="store_true",
                                  help="真正写文件（会先备份原配置）")
    snippet = hook_commands.add_parser("snippet", help="打印可手工粘贴的配置片段")
    snippet.add_argument("agent")
    doctor = hook_commands.add_parser(
        "doctor", help="用已安装的 Hook 真实探测一次决策服务")
    doctor.add_argument("agent", nargs="?", default=None,
                        help="claude_code | codex_cli | cursor（省略则全部）")

    identity = commands.add_parser(
        "identity", help="Identity migration and legacy-id alias resolution")
    identity_commands = identity.add_subparsers(dest="identity_command",
                                                required=True)
    identity_commands.add_parser(
        "backfill", help="Backfill canonical entities/aliases from legacy tables")
    identity_resolve = identity_commands.add_parser(
        "resolve", help="Resolve a legacy asset id to its canonical entity")
    identity_resolve.add_argument("asset_id")

    replay_evidence = commands.add_parser(
        "replay-evidence",
        help="Replay stored observations into a new generation (no re-collection)")
    replay_evidence.add_argument("--scan-id", type=int, required=True)
    replay_evidence.add_argument("--target-scan-id", type=int, default=None)

    purge = commands.add_parser("purge", help="按保留策略清理行为事件")
    purge.add_argument("--older-than-days", type=int, default=None)
    purge.add_argument("--source", default=None)
    purge.add_argument("--all", action="store_true", help="删除该来源的全部事件（破坏性）")

    maintain = commands.add_parser(
        "maintain", help="回填聚合、按策略清理并回收数据库空间")
    maintain.add_argument("--vacuum", action="store_true",
                          help="允许全量 VACUUM（首次启用自动回收）")
    maintain.add_argument("--json", action="store_true", help="输出原始 JSON")

    args = parser.parse_args(argv)
    engine = make_engine(args.db or DB_PATH)
    handlers = {
        "serve": lambda a, e: _serve(a, e, app_factory), "scan": _scan, "assets": _assets, "agents": _agents,
        "events": _events, "alerts": _alerts, "monitor": _monitor, "collect": _collect,
        "replay": _replay, "behavior-analyze": _behavior_analyze,
        "channels": _channels, "audit-rules": _audit_rules,
        "tetragon": _tetragon,
        "policy": _policy, "hooks": _hooks, "purge": _purge,
        "maintain": _maintain,
        "identity": _identity, "replay-evidence": _replay_evidence,
    }
    return handlers[args.command](args, engine)


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------


def _serve(args, engine, app_factory=None) -> int:
    from agent_detector.application.container import WEB_HOST, WEB_PORT
    from agent_detector.infra.config import ensure_runtime_state

    if app_factory is None:
        print("serve requires the console app factory", file=sys.stderr)
        return EXIT_ERROR
    host = args.host or WEB_HOST
    port = args.port or WEB_PORT
    try:
        import uvicorn
    except ImportError:
        print('需要 uvicorn：pip install -e ".[test]"', file=sys.stderr)
        return EXIT_ERROR
    try:
        runtime = ensure_runtime_state(host=host, port=port)
    except (OSError, RuntimeError) as exc:
        print(f"无法写入 Hook 运行时状态：{exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Agent Detector 控制台： http://{host}:{port}  （Ctrl+C 退出）")
    print(f"Hook 决策接口：{runtime['url']}（Token: {runtime['token_file']}）")
    uvicorn.run(app_factory(db_path=getattr(args, "db", None)),
                host=host, port=port, log_level="info")
    return EXIT_OK


def _scan(args, engine) -> int:
    result = run_scan(engine, active=args.active, docker_enabled=not args.no_docker)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return EXIT_OK
    observations = result["observations"]
    print(f"scan #{result['scan_id']} {result['mode']} {result['status']}: "
          f"{observations['processes']} processes, "
          f"{observations['listening_sockets']} listening sockets")
    docker_stats = result.get("docker") or {}
    print(f"  docker: {docker_stats.get('containers_total', 0)} containers, "
          f"{docker_stats.get('candidates', 0)} candidates, "
          f"{docker_stats.get('agents', 0)} agents"
          + (f" ({docker_stats.get('error')})" if docker_stats.get("error") else ""))
    for agent in result.get("entity_inventory", []):
        print(f"  [Agent] {agent['name']:<16} {agent['agent_type']:<14} "
              f"protection={agent['protection_status']:<13} "
              f"hook={agent['hook_state']:<13} instances={agent['instance_count']}")
    for entity in result.get("entity_summaries", []):
        _print_entity_row(entity, indent="  ")
    for error in result.get("errors", []):
        print(f"  error: {error['detector']}: {error['error']}", file=sys.stderr)
    return EXIT_OK


def _assets(args, engine) -> int:
    with Session(engine) as session:
        rows = EntityRepository(session).list_agents(include_hidden=True)
    if not rows:
        print("no assets recorded; run `agent-detector scan` first")
        return EXIT_OK
    for asset in rows:
        print(f"{asset['entity_id']}  {asset['name']:<20} "
              f"{asset['agent_type']:<14} version={asset['version']:<12} "
              f"status={asset.get('agent_status') or 'UNKNOWN'}")
    return EXIT_OK


def _agents(args, engine) -> int:
    with Session(engine) as session:
        repository = EntityRepository(session)
        if args.agents_command == "list":
            assets = repository.list_agents(include_hidden=False)
            if not assets:
                print("尚未建立 Agent 清单；先运行 `agent-detector scan`")
                return EXIT_OK
            for asset in assets:
                print(f"{asset['entity_id']}  {asset['name']:<16} "
                      f"{asset['agent_type']:<14} "
                      f"version={asset['version']:<12} "
                      f"status={asset.get('agent_status') or 'UNKNOWN':<12} "
                      f"instances={asset['instance_count']:<2} "
                      f"components={asset['component_count']}")
                for note in asset.get("notes", []):
                    print(f"    note: {note}")
            return EXIT_OK
        detail = repository.get_agent(args.asset_id)
        if detail is None:
            print(f"未找到 Agent 实体 {args.asset_id}", file=sys.stderr)
            return EXIT_ERROR
        print(json.dumps({**detail,
                          "instances": repository.list_instances(
                              args.asset_id, include_stopped=True),
                          "sessions": repository.list_sessions(args.asset_id)},
                         ensure_ascii=False, indent=2))
        return EXIT_OK


def _events(args, engine) -> int:
    with Session(engine) as session:
        events = BehaviorEventRepository(session).list_events(
            limit=args.limit, source=args.source, agent_label=args.agent,
            event_type=args.event_type, risk_level=args.risk)
    if args.json:
        print(json.dumps({"items": events}, ensure_ascii=False, indent=2))
        return EXIT_OK
    if not events:
        print("no behavior events on record")
        return EXIT_OK
    for event in events:
        target = event["target"] or event["endpoint"] or "-"
        decision = event["decision"] or "-"
        risk = event["risk_level"] or "-"
        print(f"{event['observed_at']} {event['source']:<11} "
              f"{event['agent_label']:<16} {event['operation']:<18} "
              f"{event['event_type']:<12} risk={risk:<9} decision={decision:<6} "
              f"pid={event['pid'] or '-'} {target[:70]}")
    return EXIT_OK


def _alerts(args, engine) -> int:
    with Session(engine) as session:
        repository = AlertRepository(session)
        items = repository.list_alerts(limit=args.limit, status=args.status)
        stats = repository.stats()
    print(f"alerts: total={stats['alert_count']} open_high={stats['open_high']} "
          f"by_risk={stats['by_risk']}")
    for alert in items:
        print(f"  #{alert['id']} {alert['created_at']} [{alert['risk_level']:<8}] "
              f"{alert['decision']:<6} {alert['status']:<12} "
              f"{alert['agent_label']:<16} {alert['title'][:50]}")
    return EXIT_OK


def _monitor(args, engine) -> int:
    from agent_detector.application.runtime.monitor import MonitorManager

    manager = MonitorManager(engine, interval=args.interval)
    duration = max(1.0, args.duration)
    print(f"observing outbound connections for {duration:.0f}s "
          f"(interval {manager.interval}s)...")
    deadline = time.monotonic() + duration
    total = 0
    try:
        while time.monotonic() < deadline:
            for observation in manager.run_once():
                total += 1
                who = observation.process_name or f"pid-{observation.pid}"
                print(f"  {who} -> {observation.host} [{observation.match_kind}]")
            time.sleep(manager.interval)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
    finally:
        manager.close()
    with Session(engine) as session:
        stats = BehaviorEventRepository(session).stats(source="netmon")
    print(f"done: {total} event(s) this window, "
          f"{stats['event_count']} netmon events on record")
    return EXIT_OK


def _collect(args, engine) -> int:
    from agent_detector.application.runtime.ingest import BehaviorIngestError, BehaviorIngestService

    try:
        service = BehaviorIngestService(engine, mode=args.mode, log_path=args.log,
                                        interval=args.interval,
                                        from_start=args.from_start)
    except BehaviorIngestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    # Inline drive (no worker thread): the published health file must still
    # report a live collector, not a stopped one.
    service.inline_loop = True
    duration = max(1.0, args.duration)
    print(f"collecting system behavior for {duration:.0f}s "
          f"(mode {service.mode}, source {service.source}, interval {service.interval}s)...")
    deadline = time.monotonic() + duration
    total = 0
    try:
        while time.monotonic() < deadline:
            for item in service.run_once():
                total += 1
                print(f"  {item['agent_label']} -> {item['operation']} "
                      f"{item['target'] or ''} [pid {item['pid']}] risk={item['risk_level']}")
            time.sleep(service.interval if service.mode == "poll" else 0.5)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
    except BehaviorIngestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        service.close()
    with Session(engine) as session:
        stats = BehaviorEventRepository(session).stats()
    print(f"done: {total} event(s) this window, "
          f"{stats['event_count']} behavior events on record")
    return EXIT_OK


def _replay(args, engine) -> int:
    from agent_detector.application.runtime.ingest import BehaviorIngestService

    result = BehaviorIngestService(engine, mode="replay").run_replay(
        args.log, format=args.format)
    if args.json:
        print(json.dumps({key: value for key, value in result.items() if key != "items"},
                         ensure_ascii=False, indent=2))
        return EXIT_OK
    print(f"replayed {result['log_path']} ({result['format']}): "
          f"{result['facts']} fact(s), {result['events']} event(s) stored")
    for item in result["items"]:
        print(f"  {item['agent_label']} -> {item['operation']} "
              f"{item['target'] or ''} [pid {item['pid']}] risk={item['risk_level']}")
    return EXIT_OK


def _channels(args, engine) -> int:
    from agent_detector.application.queries.telemetry_query import channel_availability

    availability = channel_availability()
    sysmon = availability["sysmon"]
    print(f"platform: {availability['platform']}")
    print(f"sysmon  : {'available' if sysmon.available else 'unavailable'} "
          f"({sysmon.reason or sysmon.channel})")
    if sysmon.archiving:
        fallback = "<盘符>:\\Sysmon"
        print("          警告: 当前 Sysmon 配置仍含 FileDelete(23)，被删文件正被复制到 "
              f"{', '.join(sysmon.archive_dirs) or fallback}")
        print("          修复: sysmon64.exe -c configs\\sysmon.xml"
              "（只用 FileDeleteDetected=26）")
    elif sysmon.archive_dirs:
        print(f"          提示: 发现 Sysmon 归档目录 {', '.join(sysmon.archive_dirs)}"
              "（当前配置未启用事件 23；如已清理可忽略）")
    print(f"auditd  : {'available (Linux)' if availability['auditd'] else 'unavailable'}")
    tetra = availability["tetragon"]
    print(f"tetragon: {'available' if tetra.available else 'unavailable'} "
          f"({tetra.reason or tetra.log_path})")
    print("poll    : available (无需权限，仅进程执行级)")
    print("netmon  : available (只读 socket 表与 DNS 缓存)")
    print("hook    : 需要为每个 Agent 安装 Hook，见 hooks status")
    return EXIT_OK


def _tetragon(args, engine) -> int:
    from agent_detector.infra.config import TETRA_LOG
    from agent_detector.domains.monitoring.collectors.ebpf.tetragon import (install_commands,
                                                                    policy_install_commands,
                                                                    tetragon_available,
                                                                    uninstall_commands)

    log_path = str(args.log) if args.log else TETRA_LOG
    status = tetragon_available(log_path)
    if status.available:
        print(f"tetragon: available ({log_path})")
    else:
        print(f"tetragon: unavailable — {status.reason}")
    print("\n# 部署（systemd 单机方式；本工具只打印，不提权）")
    for command in install_commands(log_path):
        print(command)
    print("\n# 网络与文件观察（TracingPolicy，安装后重启 tetragon 生效）")
    for command in policy_install_commands():
        print(command)
    print("\n# 卸载")
    for command in uninstall_commands():
        print(command)
    return EXIT_OK


def _audit_rules(args, engine) -> int:
    from agent_detector.domains.monitoring.collectors.audit.rules_template import (build_rules, install_commands,
                                                               uninstall_commands)

    try:
        rule_set = build_rules(args.watch_dir, uid_min=args.uid_min,
                               include_net=not args.no_net, include_kill=args.kill,
                               read_dirs=args.read_dir)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print("# install (run as root; this tool never elevates privileges itself)")
    for command in install_commands(rule_set, persistent=args.persistent):
        print(command)
    print("\n# uninstall")
    for command in uninstall_commands(rule_set, persistent=args.persistent):
        print(command)
    if not args.watch_dir:
        print("\nnote: no --watch-dir given, so file operations are not audited",
              file=sys.stderr)
    return EXIT_OK


def _policy(args, engine) -> int:
    from agent_detector.contracts.enums import HookEvent
    from agent_detector.contracts.models import ToolCall
    from agent_detector.domains.interception.policy.engine import PolicyEngine
    from agent_detector.domains.interception.policy.loader import load_policies
    from agent_detector.infra.db.repositories import PolicyRepository

    loaded = load_policies()
    for error in loaded.errors:
        print(f"policy load error: {error['file']}: {error['error']}", file=sys.stderr)
    if args.policy_command == "list":
        with Session(engine) as session:
            repository = PolicyRepository(session)
            repository.sync_from_ruleset(loaded.ruleset)
            overrides = repository.overrides()
            session.commit()
        engine_ = PolicyEngine(loaded.ruleset, overrides=overrides)
        for rule in engine_.rules():
            enabled = "on " if engine_.rule_enabled(rule) else "off"
            print(f"[{enabled}] p{rule.priority:<4} {rule.id:<34} "
                  f"{engine_.rule_decision(rule).value:<6} risk={rule.risk.value:<9} "
                  f"{rule.name}")
        return EXIT_OK
    tool_input: dict = {}
    if args.shell_command:
        tool_input["command"] = args.shell_command
    if args.path:
        tool_input["file_path"] = args.path
    call = ToolCall(agent_type=args.agent, event_type=HookEvent.PRE_TOOL_USE,
                    tool_name=args.tool, tool_input=tool_input, cwd=args.cwd)
    verdict = PolicyEngine(loaded.ruleset).decide(call)
    if args.json:
        print(json.dumps({"decision": verdict.decision.value, "risk": verdict.risk.value,
                          "reason": verdict.reason,
                          "matched_rules": list(verdict.matched_rules),
                          "policy_id": verdict.policy_id}, ensure_ascii=False, indent=2))
        return EXIT_OK
    print(f"decision={verdict.decision.value} risk={verdict.risk.value} "
          f"policy={verdict.policy_id or '-'}")
    print(f"reason: {verdict.reason}")
    if verdict.matched_rules:
        print(f"matched: {', '.join(verdict.matched_rules)}")
    return EXIT_OK


def _hooks(args, engine) -> int:
    from agent_detector.domains.interception.hooks.installer import (config_snippet, inspect_all, install, plan,
                                               uninstall)
    from agent_detector.domains.interception.hooks.registry import ADAPTERS

    command = args.hooks_command
    if command == "status":
        for item in inspect_all():
            print(f"{item['display_name']:<14} {item['state']:<14} "
                  f"entries={item['entries']:<2} {item['config_path']}")
            for note in list(item["notes"]) + list(item.get("spec_notes") or []):
                print(f"    note: {note}")
        return EXIT_OK
    if command == "snippet":
        snippet = config_snippet(args.agent)
        print(f"# {snippet['config_path']}")
        print(json.dumps(snippet["events"], ensure_ascii=False, indent=2))
        return EXIT_OK
    if command == "doctor":
        from agent_detector.application.workflows.hook_doctor import (run_doctor,
                                                                     run_doctor_all)
        results = ([run_doctor(args.agent)] if args.agent
                   else run_doctor_all())
        for result in results:
            status = "OK" if result.get("ok") else "FAIL"
            print(f"{result.get('agent_type', '-'):<14} {status:<4} "
                  f"decision={result.get('decision') or '-':<6} "
                  f"latency={result.get('latency_ms', '-')}ms")
            if result.get("error"):
                print(f"    error: {result['error']}")
            if result.get("stderr"):
                print(f"    stderr: {result['stderr']}")
        return EXIT_OK if all(item.get("ok") for item in results) else EXIT_ERROR
    targets = [args.agent] if args.agent else list(ADAPTERS)
    for target in targets:
        try:
            if command == "plan":
                result = plan(target)
            elif command == "install":
                result = install(target, apply=args.apply)
            else:
                result = uninstall(target, apply=args.apply)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE
        if command == "uninstall":
            print(f"{target}: uninstall removed={result['removed']} "
                  f"written={result['written']} ({result['config_path']})")
        else:
            print(f"{target}: {command} changed={result['changed']} "
                  f"written={result['written']} ({result['config_path']})")
        if result.get("backup"):
            print(f"    backup: {result['backup']}")
        if not result["written"]:
            print("    （dry-run：未写入任何文件；加 --apply 才会修改配置并备份）")
    return EXIT_OK


def _identity(args, engine) -> int:
    from sqlalchemy.orm import Session
    from agent_detector.infra.db.repositories.identity_repository import IdentityRepository

    with Session(engine) as session:
        repo = IdentityRepository(session)
        if args.identity_command == "backfill":
            print(json.dumps({
                "deprecated": True,
                "message": "v12 canonical migration is already applied; "
                           "legacy asset tables are no longer used",
            }, ensure_ascii=False, indent=2))
            return EXIT_OK
        row = repo.get_alias(args.asset_id)
        if row is None:
            print(f"unresolved: {args.asset_id}")
            return EXIT_OK
        status = row.status or "OK"
        print(f"{args.asset_id} -> {row.entity_id} ({status})")
        return EXIT_OK


def _replay_evidence(args, engine) -> int:
    from agent_detector.application.workflows.replay_workflow import replay_scan_evidence

    with Session(engine) as session:
        target = args.target_scan_id
        if target is None:
            target = ScanRepository(session).create("replay")
        stats = replay_scan_evidence(session, args.scan_id, target)
        ScanRepository(session).finish(target, "completed", stats)
        session.commit()
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    return EXIT_OK


def _behavior_analyze(args, engine) -> int:
    from agent_detector.application.runtime.behavior_analysis import (
        rebuild_all_chains, rebuild_entity_chains)
    from agent_detector.application.runtime.classification import (
        backfill_classifications)

    backfilled = 0 if args.skip_backfill else backfill_classifications(engine)
    if args.entity:
        chains = {args.entity: rebuild_entity_chains(engine, args.entity)}
    else:
        chains = rebuild_all_chains(engine)
    result = {"classified": backfilled, "chains": chains}
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"classified: {backfilled} event(s)")
        print(f"chains: {sum(chains.values())} across {len(chains)} entity(ies)")
    return EXIT_OK


def _purge(args, engine) -> int:
    from agent_detector.application.runtime.retention import (
        clear_behavior_events, get_retention_policy, purge_behavior_events,
        purge_behavior_events_by_policy)

    if args.all:
        removed = clear_behavior_events(engine, source=args.source)
        print(f"deleted {removed} behavior event(s) ({args.source or 'all sources'})")
        return EXIT_OK
    # Explicit CLI windows purge everything in range (no maintenance cap).
    limit = 1_000_000_000
    if args.older_than_days is not None:
        days = args.older_than_days
        if days <= 0:
            print("retention disabled (0 days); nothing purged")
            return EXIT_OK
        removed = purge_behavior_events(engine, days, source=args.source,
                                        max_rows=limit)
        print(f"purged {removed} behavior event(s) older than {days} day(s)")
        return EXIT_OK
    # No explicit window: apply the per-source policy (runtime overrides,
    # factory defaults, then the global fallback).
    policy = get_retention_policy(engine)
    if args.source:
        days = policy.effective(args.source)
        if days <= 0:
            print(f"retention disabled for source {args.source}; nothing purged")
            return EXIT_OK
        removed = purge_behavior_events(engine, days, source=args.source,
                                        max_rows=limit)
        print(f"purged {removed} behavior event(s) from {args.source} "
              f"older than {days} day(s)")
        return EXIT_OK
    result = purge_behavior_events_by_policy(engine, policy, max_rows=limit)
    print(f"purged {result['removed']} behavior event(s) per source policy: "
          + ", ".join(f"{name}={days}d" for name, days in sorted(
              (name, policy.effective(name)) for name in result["cutoffs"])))
    return EXIT_OK


def _maintain(args, engine) -> int:
    from agent_detector.application.runtime.retention import run_maintenance

    result = run_maintenance(engine, allow_vacuum=args.vacuum, trigger="cli")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return EXIT_OK
    if result.get("skipped"):
        print(f"maintenance skipped: {result['skipped']}")
        return EXIT_OK
    rollup = result.get("rollup", {})
    events = result.get("behavior_events")
    ledger = result.get("ledger", {})
    space = result.get("space", {})
    removed = events.get("removed") if isinstance(events, dict) else 0
    print(f"rollup: {rollup.get('hours', 0)} hour(s), {rollup.get('days', 0)} day(s)")
    print(f"behavior events removed: {removed}")
    print(f"ledger removed: observations={ledger.get('observations', 0)}, "
          f"claims={ledger.get('claims', 0)}")
    print(f"database: {space.get('size_bytes', 0)} bytes, "
          f"free pages={space.get('freelist_count', 0)}, "
          f"vacuum={space.get('vacuum', 'none')}")
    return EXIT_OK


def _print_entity_row(entity: dict, indent: str = "") -> None:
    states = ",".join(entity["states"]) or "UNKNOWN"
    version = entity["version"]
    source = f" ({entity['version_source']})" if version != "UNKNOWN" else ""
    key = entity.get("entity_id") or "未归属"
    print(f"{indent}{entity['name']:<24} {entity['asset_type']:<16} [{states}] "
          f"version={version}{source} confidence={entity['confidence']:.2f} "
          f"entity={key}")


if __name__ == "__main__":
    sys.exit(main())