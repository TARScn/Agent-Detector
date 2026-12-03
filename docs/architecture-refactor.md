# 分层架构与并行开发边界（2026-12 重构后）

> 状态：已落地。基线分支 `feat/rebuild-project-framework`，架构门禁
> `tests/unit/test_architecture.py` 为 0 违规（无 allowlist、无 shim）。
> 历史方案见 `agent_detector.md`；本文是执行后的权威目录与规则说明。

## 1. 五层单向依赖

```text
contracts/     Layer 0  枚举、DTO、SPI Protocol、路径/脱敏、纯规则
infra/         Layer 1  SQLite、Docker API、OS 进程、文件/日志读取
domains/       Layer 2  identity / coverage / correlation / aggregation
                        discovery / monitoring / interception
application/   Layer 3  container、queries、workflows、runtime、cli
console/       Layer 4  api（薄路由 + Pydantic）、web/next
hook_bridge/   独立包   仅 stdlib，位于 Agent 工具调用路径
```

规则（CI 强门禁）：

- 只允许向下依赖：`console → application → domains → infra → contracts`。
- `contracts/` 只 import 自身；不做任何 I/O。
- `infra/` 只 import `contracts/` + `infra/`；repository 不得 import domain。
- `domains/` 允许 `contracts/`、`infra/`、自身子域；**禁止兄弟域互导**，
  禁止 `sqlalchemy` / `fastapi`。
- `application/` 允许前三层；不得 import `console/`。
- `console/api/` 禁止 `sqlalchemy`、禁止路由互调；只通过 `app.state.container`
  调用 application。
- `hook_bridge/` 只允许标准库。
- 全仓禁止相对 import。

## 2. 关键目录

```text
src/agent_detector/
  contracts/
    enums.py models.py facts.py state.py discovery.py monitoring.py
    freshness.py predicates.py fingerprints.py fingerprints_match.py
    identity.py ports.py paths.py security.py
  infra/
    config.py
    db/engine.py uow.py batching.py runtime_settings.py
    db/tables/                 # 37 张表按域拆分
    db/repositories/           # 实现 contracts DTO 的 SQL 适配器
    docker/ process/ fs/
  domains/
    identity/ coverage/ correlation/ aggregation/
    discovery/{fingerprints,manifest,probes,scanner,providers,sources,tools,stages.py}
    discovery/data/{agents.yaml,docker_hints.yaml,llm_providers.yaml,
                    mcp_workspace_sources.yaml,manifests/*.yaml,
                    fingerprints/framework_*.yaml}
    monitoring/{collectors,detection}
    interception/{hooks,policy}
  application/
    container.py               # AppContainer；create_default_container()
    queries/                   # overview/agent/attention/evidence/event/...
    workflows/
      scan_workflow.py scan/{runner,evidence,inventory,...}
      replay_workflow.py ingest/hook_decision/settings...
    runtime/                   # monitor / ingest / collector / retention
    cli/                       # CLI implementation（console.cli 只是 shim）
  console/
    api/                       # 路由 + Pydantic responses
    cli/main.py                # 入口 shim
    web/next/                  # Vite 构建产物
```

## 3. 冻结的 SPI（`contracts/ports.py`）

| Protocol | 用途 |
| --- | --- |
| `DiscoveryProvider` | 一个发现源返回标准 `DiscoveryContribution`，`ScanWorkflow` 只遍历注册表 |
| `FactCollector` | 行为/事实采集通道（sysmon/auditd/tetragon/poll/netflow） |
| `StateInputPort` | 状态机读取 claims/context/previous durable；SQL 实现在 `infra/db/repositories/state_input.py` |
| `DockerClientPort` | 只读 Docker API，测试/脚本注入 fake |
| `ProcessInspectorPort` | 单 PID 实时查询 |
| `ProbeCacheStore` | 深探测缓存适配器 |

## 4. 状态机收口

- 裁决规则只在 `domains/aggregation/state_rules.py`（纯函数，零 SQLAlchemy）。
- 读侧新鲜度/降级只在 `contracts/freshness.py`，`EntityRepository` 与写侧共用。
- `infra/db/repositories/state_input.py` 负责 ORM → DTO；`application/workflows/scan/state_resolver.py`
  是历史 entry point 的兼容适配器。
- `RUNNING` 仅当代 claim；未复核保留 `last_known`；归档只走完整覆盖 + 目标性复核。
- MCP：`last_verified_protocol_version/server_info/at` 与 `probe_verification`
  持久化；失败/未探测不清空 last-known。

## 5. 五条并行泳道

| 泳道 | 目录边界 | 冻结契约 |
| --- | --- | --- |
| A 资产发现与 MCP | `domains/discovery/`、`infra/db/tables/mcp.py`、`tests/unit/discovery/` | `DiscoveryProvider`、`DockerClientPort` |
| B 内核与主机监控 | `domains/monitoring/`、`infra/process/`、`configs/` | `FactCollector`、`BehaviorFact` |
| C 身份、拓扑与状态机 | `domains/{identity,correlation,coverage,aggregation}/`、`contracts/state.py` | `StateInputPort`、`DockerClientPort` |
| D 前置拦截与策略 | `domains/interception/`、`hook_bridge/` | `HookAdapter`、`ToolCall`、`PolicyVerdict` |
| E 控制台与交互 | `application/{queries,runtime}/`、`console/api/`、`console/cli/`、`frontend/` | OpenAPI + `AppContainer` |

Contract-first：`contracts/` 或 API Schema 变更单独小步先行合入；`openapi.json`
由 `scripts/export_openapi.py` 导出，前端类型由 `npm run gen:api` 生成。

## 6. 验证

```bash
python -m pytest -q                      # 全量（含架构门禁）
python -m compileall -q src
python scripts/mcp-verify/run_verify.py --report mcp-verify-report.md
python scripts/export_openapi.py
cd frontend && npm run gen:api && npm run build
```

## 7. 当前明确边界

- 容器 MCP 归因只在 published port 能闭环时成立；容器内配置文件尚未扫描。
- Shadow/undeclared MCP 仍未发现（配置驱动）。
- MCP 工具描述只展示计数/投毒 badge，不展示清洗后的正文。
- 静态复核不会删除历史：完整覆盖 + 目标性复核才归档。