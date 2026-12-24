# 当前架构 / 验收范围

> 2026-12 分层重构后的权威目录与依赖规则见
> [architecture-refactor.md](architecture-refactor.md)；V1.2 状态、证据与身份基线见
> [architecture-v1.2.md](architecture-v1.2.md)；Agent Manifest 与原子工具见
> [agent-manifest.md](agent-manifest.md)；AI-BOM 独立模块见 [ai-bom.md](ai-bom.md)。

Windows-first · 工程实现说明。产品设计稿见 `J:\myNotes\plans\agent探测实现.md`。

## 三种模式与独立模块

| 模式 | 做什么 | 能做到什么 | 做不到什么 |
| --- | --- | --- | --- |
| Discovery | 进程、安装记录、Agent 配置、MCP 配置、扩展目录、Docker 容器 → 稳定资产身份 | 发现 Agent、版本（带来源）、运行实例、MCP 与组件依赖 | 不保证判定"这个进程一定是某个 Agent"，只给证据与置信度 |
| Monitor | Sysmon / auditd / Tetragon / 采样 / 出站连接 / 原生 Hook 事件 → 统一行为事件 | 观察进程、文件、网络与工具调用 | 观察不等于拦截：系统级行为无法提前阻断 |
| Protect | Agent 原生 PreToolUse → 策略引擎 → 平台原生响应 | 在受支持 Agent 的工具调用**执行前** allow / ask / deny | 只覆盖接入 Hook 且经过检查点的调用；未适配的 Agent 不保证 |

AI-BOM 是并列的**独立垂直模块**（`src/agent_detector/aibom/`），不参与上述三条核心链路：
对本地项目目录离线生成 AI-BOM 并融合漏洞、CISA KEV 与 Agent 工具/MCP 风险拓扑。
它使用独立数据目录与工具链，不写核心数据库，也不复用核心扫描锁。

## 数据链路

```
【Agent 发现】
domains/discovery（manifest 工具运行时 / framework / docker / mcp / http_probe）
    → DiscoveryContribution / HostFacts
    → domains/identity（canonical entity_id / entity_keys / aliases）
    → EvidenceLedger（observations → claims）→ domains/aggregation/state_rules（四维投影）
    → application/workflows/scan（runner / evidence / inventory / projection）
    → infra/db repositories（entities / entity_snapshots / observations / claims / components）
    → application/queries + console/api + frontend

【行为监测】
原生 Hook ────┐
Sysmon ───────┤
auditd ───────┼──> domains/monitoring/collectors（registry：open / read / preflight）
Tetragon ─────┤        → contracts.facts.BehaviorFact
采样 poll ────┤        → domains/monitoring/detection（behavior_rules / attribution /
出站连接 ─────┘             process_graph / risk / llm_intel）
                       → application/runtime/ingest（抑制窗口 + 速率上限 + 保留清理）
                       → behavior_events（source 区分通道）
                       → domains/monitoring/analysis（语义分类 / 行为链 / 画像）

【执行前拦截】
Agent 工具调用 → hook_bridge（stdlib，python -S，runtime 描述符 + Token）
    → POST /internal/v1/hooks/decide（loopback + Token）
    → hooks/normalizer（统一 ToolCall，平台差异止于此）
    → policy/engine（确定性规则，首个命中胜出，不调用 LLM）
    → 记录事件 + 生成告警
    → interception/hooks 适配器转换成该 Agent 的原生响应（JSON 或退出码）→ 返回 Agent

【AI-BOM（独立模块）】
本地项目目录 → cdxgen（CycloneDX AI-BOM）
            → osv-scanner --offline（匹配 OSV 离线库）
            → agentic-radar（独立 venv，识别 Agent 工具 / MCP）
            → fusion（漏洞 + KEV + 四层 DAG + 风险路径）
            → runs/<id>/risk_topology.json → latest.json → 控制台 AI-BOM 页
```

## 目录结构（`src/`）

```text
agent_detector/
  contracts/      Layer 0：枚举、DTO、SPI Protocol、路径/脱敏、纯规则（不做 I/O）
  infra/          Layer 1：SQLite、Docker API、进程/文件/日志读取、配置、运行时设置
  domains/        Layer 2：identity / coverage / correlation / aggregation /
                  discovery / monitoring / interception
  application/    Layer 3：container、queries、workflows（scan/replay/hook）、runtime、cli
  console/        Layer 4：api（薄路由 + Pydantic）、cli shim、web/next（React 构建产物）
  aibom/          独立垂直模块：toolchain / offline_db / pipeline / fusion / service
hook_bridge/      独立包：仅标准库，位于 Agent 工具调用路径
frontend/         React 18 + TypeScript + Vite + TDesign 源码
```

各层依赖规则与门禁见 [architecture-refactor.md](architecture-refactor.md)；
`aibom/` 的隔离由 `tests/unit/test_aibom_architecture.py` 单独门禁。

## 核心定义

- **Asset / Entity**：稳定身份为 canonical `entity_id`；`entity_keys` 与 `entity_aliases`
  保存业务键与历史别名，与 PID、安装路径解耦。重扫只更新 last_seen 与快照。
- **Instance**：`instance_id` 由资产、PID 与启动时间派生（Windows 会复用 PID，PID 不能当身份）。
- **状态四维**：`presence` / `agent_status` / `verification` / `lifecycle` 分开裁决，并输出
  `reason_code`；未复核资产保留 last known 状态并标注，不静默消失。展示层再派生
  `run_state` / `protection_display` / `freshness_notice` / `bucket` 等只读字段。
- **Protection status**：`PROTECTED / CONFIGURED / UNPROTECTED / MONITOR_ONLY`（展示层），
  由 Hook 配置与运行证据裁决；`PROTECTED` 只在 `ENFORCEMENT_VERIFIED` 时出现。
- **Fact**：跨平台事实（kind / pid / ppid / argv / 路径 / 结果），Sysmon、auditd、Tetragon
  与 poll 都归一到它，上层只认事实。
- **Behavior event**：统一表 `behavior_events`，`source` 区分通道
  （`native_hook / sysmon / auditd / tetragon / poll / netmon`）。
- **Decision**：allow / ask / deny / audit；`decision=allow` **不推导**
  `execution_status=successed`，后者要由 PostToolUse 确认。
- **Evidence**：只存路径、键名、大小、mtime、脱敏后的命令行；不存文件内容与凭据原文。

## 能力边界（写在代码与界面里，不只写在文档里）

- Hook 只覆盖经过检查点的调用：Codex 官方说明部分执行路径可能绕过 Hook，Cursor 内部文件
  操作不经检查点；未适配的 Agent 不宣称可拦截。
- 当前 Hook 适配器：Claude Code、Codex CLI、GitHub Copilot CLI、OpenCode、Cline CLI
  （已按真实安装核对）；Cursor（`beforeShellExecution` / `beforeMCPExecution`）与 Kiro CLI
  （按 v1 文档实现）标记为 `schema_verified=False`，界面显示"待验证"。
- 未安装 Hook 的 Agent 一律显示"仅监测"，界面与 CLI 都不会声称已保护。
- 用户级 Hook 不具备不可篡改性（同权限用户可改），企业级需要托管配置与签名。
- WSL2 内的 Agent 不在首期范围：发行版运行在子 PID namespace，auditd 与 Windows 侧 Hook 均不可用。
- AI-BOM 不安装目标项目依赖、不执行项目代码；首次准备环境与离线库同步需联网，扫描阶段离线。

## 验收（当前状态）

1. 控制台与 API 可启动：`agent-detector serve` → `GET /api/health`、`GET /api/v1/overview`。
2. 扫描产出 canonical 实体、运行实例、版本来源与证据；Agent 资产带能力矩阵与保护状态。
3. 决策链路闭环：`hook_bridge` → `/internal/v1/hooks/decide` → 策略 → 阻断/放行 → 事件 + 告警；
   `pytest` 覆盖策略语义、7 个适配器响应、安装器、决策接口与 SSE。
4. 采集通道均"如实汇报"：缺失前置条件时返回原因而不是空跑；auditd 无 root 时降级为采样并说明。
5. 策略可在控制台编辑启用状态、决策与匹配条件，覆盖存储与 YAML 基线分离，`reset` 可回到基线；
   LLM 不参与必经决策。
6. 控制台页面（总览 / 资产 / 事件 / AI-BOM / 告警 / 安全策略 / 采集管理 / 系统设置）可用，
   未完成能力显式标注。
7. AI-BOM：准备运行环境 → 离线扫描本地目录 → 展示风险拓扑、漏洞/工具风险与无依赖风险组件；
   设置页可开关离线库自动更新。

## 后续迭代

- 采集通道：ETW、容器内行为采集、WSL2 采集模块、更多 Tetragon TracingPolicy 场景。
- 拦截面：Gemini CLI 适配器、MCP 工具级策略、Windows Named Pipe + 用户 SID 的决策通道。
- 治理面：策略签名、企业托管配置、告警通知与报表、多用户与权限、全局搜索。
- AI-BOM：更多 Agent 框架分析器、更多生态离线库、任务取消与进度细化。
