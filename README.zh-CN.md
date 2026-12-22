<div align="center">

# Agent Detector

**发现、观测并前置阻断本机上运行的 AI Agent。**

[English](README.md) · **简体中文**

[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](pyproject.toml)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey?style=flat-square)](#环境与可选组件)
[![Console](https://img.shields.io/badge/console-React%2018%20%2B%20TDesign-1677ff?style=flat-square)](frontend/)
[![Version](https://img.shields.io/badge/version-0.2.0-informational?style=flat-square)](pyproject.toml)

</div>

![Agent Detector 控制台总览](docs/screenshots/overview.png)

Agent Detector 是本机 AI Agent 的安全检测与行为治理工具。它不是 Agent 开发框架，
而是独立运行在 Agent 外部的监测工具：观察 Agent 对进程、文件、网络与工具调用的真实行为，
并在 Agent 提供原生 `PreToolUse` Hook 时，于**工具调用执行前**做出阻断。

建模方式参考 Microsoft Agent 365 / Defender：稳定资产身份、带证据的状态、显式覆盖范围，
并且严格区分**已观测**与**已强制**。

> 监测到进程正在删除文件，不代表能在删除前阻止它。只有接入原生 Hook 的 Agent 才能被前置阻断，
> 未接入的在界面上一律显示为「仅监测」，不会伪装成已保护。

---

## 为什么需要它

Claude Code、Codex CLI、Cursor 这类编码 Agent 会在开发者本机执行命令、修改文件、安装依赖、
读取凭据。它们能力强、生命周期长，却几乎不在传统端点资产清单里：Agent 不只是一个进程，
它的版本无法从进程名推断，也可能以容器形态存在。

Agent Detector 用证据而不是猜测回答四个问题：

1. **装了什么** —— 与 PID 无关、重启后依然稳定的 canonical 资产身份。
2. **在跑什么** —— 运行实例、会话以及它们发起的工具调用。
3. **做了什么** —— 来自 Hook、系统遥测与网络观察的统一行为时间线。
4. **能不能拦** —— 在工具调用链路上给出确定性的 `allow` / `ask` / `deny` 决策。

## 三种能力

| 模式 | 数据来源 | 能做到 |
| --- | --- | --- |
| **Discovery** | 进程、安装记录、Agent 与 MCP 配置、Docker 容器 | 发现 Agent，给出稳定身份、带来源的版本、运行实例与会话 |
| **Monitor** | Sysmon · auditd · Tetragon (eBPF) · 进程采样 · 出站连接 · 原生 Hook | 进程 / 文件 / 网络 / 工具调用行为 |
| **Protect** | 原生 `PreToolUse` Hook（Claude Code、Codex CLI、Cursor、GitHub Copilot CLI、OpenCode、Cline CLI、Kiro CLI） | 在工具调用**执行前** allow / ask / deny |

## 特性

- **Canonical 实体身份** —— 资产以 canonical `entity_id` 为主键，与 PID、安装路径解耦；
  `entity_aliases` 永久保留，历史事件与告警在迁移后仍可只读解析。
- **证据账本** —— 每个状态结论都带产生它的观测（`claims` → `claim_evidence`），
  状态可回放、可审计，而不只是展示。
- **四维状态投影** —— `presence` / `agent_status` / `verification` / `lifecycle` 分开裁决，
  输出明确 `reason_code`；未复核的资产保留 last known 状态并标注「未复核」，不会静默消失。
- **六条采集通道** —— Hook、Sysmon、auditd、Tetragon、进程采样、出站连接。
  每条通道各自上报可用性；缺少前置条件只降级该通道，绝不伪装成健康。
- **确定性策略引擎** —— 13 条内置规则，决策链路不调用 LLM。规则可在控制台停用、改判决策，
  也可编辑匹配条件并立即生效；`reset` 可回到 YAML 基线。
- **fail-closed 前置拦截** —— 决策服务不可达时默认拒绝调用
  （`AGENT_DETECTOR_HOOK_FAILURE_MODE=allow` 可改为审计放行）。
  `allow` 不等于执行成功：由 `PostToolUse` 事件的 `execution_status` 确认。
- **容器形态发现** —— 只读 Docker API（永不 `docker exec`），可发现 Dify、n8n、OpenClaw、
  Langflow 等以容器部署的 Agent 及其组件。
- **离线回放** —— audit 日志与 Tetragon 导出可在任意平台回放
  （`agent-detector replay`），无需目标主机即可开发和验证检测规则。
- **AI-BOM 风险拓扑** —— 用 cdxgen v13、OSV 离线库、CISA KEV、agentic-radar 与通用静态分析器
  扫描任意本地项目目录，并在控制台查看 Agent → 工具/MCP → 依赖的风险路径、排序后的危险路径、
  漏洞明细、Prompt/MCP 暴露面与可下载评估情报包；作为独立模块运行，使用自己的数据目录，
  不写核心资产/告警数据库（[详见 docs/ai-bom.md](docs/ai-bom.md)）。
- **React 控制台** —— 状态、保护、覆盖、身份语义全部由后端裁决，前端只负责呈现
  （见 [API 契约](docs/web-console-contract.md)）。

## 快速开始

Windows（PowerShell）：

```powershell
# 1. 安装：创建虚拟环境 + 可编辑安装 + 通道体检 + 生成 Hook Token
powershell -ExecutionPolicy Bypass -File scripts\install.ps1

# 2. 启动控制台 http://127.0.0.1:8787
.venv\Scripts\python.exe -m agent_detector.console.cli.main serve

# 3. 首次扫描（另开一个终端）
.venv\Scripts\python.exe -m agent_detector.console.cli.main scan
```

Linux / macOS（采集通道会自动降级）：

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
uvicorn agent_detector.console.api.app:app --host 127.0.0.1 --port 8787
agent-detector scan
```

`install.ps1` 明确**不做**的事：不安装 Sysmon、不写入任何 Agent 的 Hook 配置、不提权、
不注册开机自启。

随时体检各通道真实状态：

```powershell
agent-detector channels          # 或控制台「采集管理」页
```

### 环境与可选组件

Python 依赖由 `pip` 处理。下面全部是可选项——一个都不装也能启动，
缺失的通道会如实显示为「不可用 / 降级」。

| 组件 | 必需性 | 用途 | 平台 |
| --- | --- | --- | --- |
| Python ≥ 3.11（用到 `tomllib`） | 必需 | 运行本体 | 全平台 |
| Node.js ≥ 24 + npm | 可选* | AI-BOM 运行环境准备（本地 cdxgen v13，ESM-only）与前端开发；仓库已带构建产物 | 全平台 |
| Docker Desktop / Engine | 可选 | 容器形态 Agent 发现 | 全平台 |
| Sysmon | 可选 | 进程 / 网络 / 文件 / DNS 事件 | Windows |
| auditd | 可选 | 系统调用级审计规则 | Linux（WSL2 不可用） |
| Tetragon | 可选 | 带容器身份的 eBPF 行为采集 | Linux 内核 ≥ 4.19 |
| Claude Code / Codex CLI / Cursor / Copilot CLI / OpenCode / Cline / Kiro | 可选 | 被监测与拦截的 Agent 本体 | 各产品官方渠道 |

\* 前端源码在 [`frontend/`](frontend/)，改动后用 `scripts\build-web.ps1` 重新构建；
  首次准备 AI-BOM 运行环境时也需要 Node/npm 安装本地 cdxgen。

**Sysmon**（Windows，需管理员）：

```powershell
winget install Microsoft.Sysinternals.Sysmon --source winget
sysmon64.exe -accepteula -i configs\sysmon.xml
```

模板只启用 `FileDeleteDetected`（事件 26）。**不要启用 `FileDelete`（事件 23）**：
Sysmon 会把每个被删文件复制到 `<盘符>:\Sysmon`（`ArchiveDirectory` 的默认值，不传
`-a` 也生效），一次开发会话曾写掉 96 GB 并占满系统盘。已安装时用
`sysmon64.exe -c configs\sysmon.xml` 热更新即可。

**必须给通道设体积上限**：通道若处于保留/自动备份模式（`retention`/`autoBackup`），
日志写满后会持续生成归档文件，可撑爆系统盘。设为循环覆盖并封顶（此处 500 MB，
按磁盘余量调整）：

```powershell
wevtutil sl Microsoft-Windows-Sysmon/Operational /rt:false /ab:false /ms:524288000
```

控制台通常以普通权限运行，读不到 Sysmon 通道，需追加一条用户读权限
（必须传**完整 SDDL**，`YOUR-SID` 用 `whoami /user` 查询）：

```powershell
wevtutil sl Microsoft-Windows-Sysmon/Operational ^
  /ca:"O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x1;;;BO)(A;;0x1;;;SO)(A;;0x1;;;S-1-5-32-573)(A;;0x1;;;YOUR-SID)"
```

已有配置时先用 `sysmon64.exe -c` 导出再合并，不要整份覆盖。详见
[docs/windows.md](docs/windows.md)。

**Tetragon**（Linux，需 root）：安装 v1.7.1，把事件导出到 JSON 文件并开启进程命名空间事件；
本工具只 tail 导出文件，不加载 eBPF 程序：

```bash
curl -fSL -o /tmp/tetragon.tar.gz https://github.com/cilium/tetragon/releases/download/v1.7.1/tetragon-v1.7.1-amd64.tar.gz
sudo tar -xzf /tmp/tetragon.tar.gz -C /tmp
sudo bash /tmp/tetragon-v1.7.1-amd64/install.sh
sudo mkdir -p /var/log/tetragon
sudo printf '/var/log/tetragon/events.json\n' > /etc/tetragon/tetragon.conf.d/export-filename
sudo printf 'true\n' > /etc/tetragon/tetragon.conf.d/enable-process-ns
sudo systemctl restart tetragon
```

`agent-detector tetragon` 可随时打印通道状态与上述命令。auditd 用
`agent-detector audit-rules --watch-dir /path` 打印规则与安装命令；工具不会自动提权。

## 控制台

控制台是 React 18 + TypeScript + Vite + TDesign 应用，构建产物位于
`src/agent_detector/console/web/next/`，由本地 API 服务提供。视觉风格参考
Microsoft 365 admin center / Agent 365：白色命令栏、分组左导航、卡片式内容区与状态徽章。

<table>
<tr>
<td width="50%"><img src="docs/screenshots/assets.png" alt="资产清单"></td>
<td width="50%"><img src="docs/screenshots/asset-detail.png" alt="资产详情"></td>
</tr>
<tr>
<td><sub><b>资产清单</b> —— 当前资产 / 需关注 / 已归档分桶，运行状态与防护状态筛选，版本与实例 / 会话数。</sub></td>
<td><sub><b>资产详情</b> —— 身份与新鲜度、保护依据、版本来源、运行实例，以及行为 / 关系 / 证据 Tab。</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/alerts.png" alt="风险告警"></td>
<td><img src="docs/screenshots/policies.png" alt="安全策略"></td>
</tr>
<tr>
<td><sub><b>风险告警</b> —— 阻断调用与高风险发现，按风险 / 决策 / 状态筛选，可确认 / 解决。</sub></td>
<td><sub><b>安全策略</b> —— 每条规则的决策、风险、启用状态与更新时间；在抽屉中编辑启用状态、决策与匹配条件。</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/events.png" alt="行为时间线"></td>
<td><img src="docs/screenshots/collectors.png" alt="采集管理"></td>
</tr>
<tr>
<td><sub><b>行为时间线</b> —— 统一事件流，按 Agent / 来源 / 风险 / 决策 / 执行筛选，SSE 实时追加。</sub></td>
<td><sub><b>采集管理</b> —— 行为通道状态与启停，以及各 Agent 的 Hook 安装状态。</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/screenshots/ai-bom.png" alt="AI-BOM 依赖风险拓扑与攻击路径"></td>
<td width="50%"><img src="docs/screenshots/ai-bom-vulns.png" alt="AI-BOM 漏洞明细"></td>
</tr>
<tr>
<td><sub><b>AI-BOM</b> —— 风险中心的依赖拓扑与 Agent → 工具/MCP → 依赖攻击路径、利用分。</sub></td>
<td><sub><b>AI-BOM 明细</b> —— 组件漏洞（级别、修复版本、CISA KEV、外链）、工具风险、已折叠组件与 Prompt / MCP 暴露面。</sub></td>
</tr>
</table>

| 页面 | 内容 |
| --- | --- |
| 总览 | 发现 Agent、今日行为、已阻断、未启用拦截；事件趋势、资产分布、实时事件 |
| 资产 | 资产清单；详情页含身份、实例、会话、MCP、证据 |
| 行为时间线 | 统一事件流（Hook / Sysmon / auditd / Tetragon / 采样 / 网络），SSE 实时追加 |
| 安全策略 | 13 条内置规则；可编辑启用状态、决策与匹配条件，支持恢复 YAML 基线并立即生效 |
| 风险告警 | 阻断调用与高风险事件，可确认 / 解决 |
| 采集管理 | 六通道状态、通道启停、Hook 安装 / 卸载（确认后写入并备份） |
| AI-BOM | 选择本地工作目录，首次准备工具链与离线库，离线扫描并查看风险拓扑、排序后的攻击路径、漏洞与工具风险、已折叠组件与 Prompt / MCP 暴露面；可导出 JSON 评估报告 |
| 设置 | 系统信息、Hook 状态、auditd 规则生成器、支持矩阵、待开发清单；AI-BOM 离线库自动更新开关 |

页面上标注「待开发」的部分是明确的未完成能力（例如告警通知渠道），
不会伪装成已实现。

### AI-BOM 风险拓扑

左侧栏进入 **AI-BOM**。首次使用时点击 **准备运行环境**：在模块数据目录安装固定版本
`cdxgen 13.11.0`（`@cdxgen/cdxgen`）、`osv-scanner v2.8.0` 和独立虚拟环境中的
`agentic-radar 0.14.2`，并下载 16 个默认 OSV 生态与 CISA KEV。随后选择任意本地项目目录并
点击 **开始扫描**，后续扫描全程离线（cdxgen + best-effort AI 扫描 → osv-scanner →
agentic-radar 多框架 + generic 静态分析 → 融合层 → 危险路径）。

结果包含四层依赖风险图（Agent → 工具/MCP/模型 → 直接依赖 → 传递依赖）与风险路径、排序后的
`redteam_dossier.json`（间接注入链、高危操作直连、组件漏洞可达、MCP 权限风险）、组件漏洞明细
（严重度、修复版本、CISA KEV、NVD/GHSA/OSV 链接）、带 OWASP 映射的工具风险、Prompt/MCP
暴露面，以及被折叠的无害组件列表。每次扫描写入独立的 `runs/<id>/`，全部步骤成功后才原子
替换 `latest.json`，仅保留最近 5 次结果。

设置页的 **离线库自动更新** 开关开启后，在控制台服务运行期间每 24 小时刷新 OSV 离线库
与 KEV；默认关闭。模块配置保存在自己的 `config.json`，不写核心表，也不复用核心扫描锁
或全局进度条；目录浏览、扫描与设置写入仅允许本机访问。运行数据默认位于数据库同级 `aibom/`
目录，可用 `AGENT_DETECTOR_AIBOM_DATA_DIR` 调整。管线、数据布局、API 与限制详见
[docs/ai-bom.md](docs/ai-bom.md)。

## 工作原理

```
             ┌──────────────────── Console (React 18 · TDesign) ────────────────────┐
             │ 总览 · 资产 · 时间线 · AI-BOM · 策略 · 告警 · 采集管理 · 设置         │
             └───────────────────────────────▲──────────────────────────────────────┘
                                             │ REST + SSE · 127.0.0.1:8787
┌────────────────────────────────────────────┴─────────────────────────────────────────┐
│                                 agent-detector core                                  │
│                                                                                      │
│  Discovery  文件系统 · 安装记录 · Agent/MCP 配置 · Docker API                          │
│             → canonical 实体 → 证据账本 → 四维状态投影                                 │
│                                                                                      │
│  Monitor    Sysmon · auditd · Tetragon · 进程采样 · netmon                            │
│             → behavior_events → 策略引擎 → 告警                                       │
│                                                                                      │
│  Protect    PreToolUse Hook → POST /internal/v1/hooks/decide → allow · ask · deny     │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

拦截链路刻意做得很小：`hook_bridge`（仅标准库）位于 Agent 的工具调用路径内，通过回环地址 +
Token 调用决策接口，由策略引擎给出确定性决策（不调用 LLM），记录事件与告警，
再转换为该 Agent 的原生 Hook 响应。

```powershell
agent-detector hooks status                      # 各 Agent 的 Hook 配置状态
agent-detector hooks plan claude_code            # dry-run：打印将要写入的内容
agent-detector hooks install claude_code --apply # 写入（先备份，只增删本工具的条目）
agent-detector hooks uninstall cursor --apply
agent-detector policy test --command "rm -rf ~/.ssh"
```

详见 [docs/hooks.md](docs/hooks.md) 与 [docs/policy.md](docs/policy.md)。

## 支持的 Agent

| Agent | 发现 | 监测 | 拦截 | 说明 |
| --- | --- | --- | --- | --- |
| Claude Code | P0 | P0 | P0 | 原生 `PreToolUse`/`PostToolUse` Hook，Token 鉴权 |
| Codex CLI | P0 | P0 | P0 | 已按 0.167 实测；部分执行路径可能绕过 Hook |
| Cursor | P0 | P0 | P0 | 仅 `beforeShellExecution` / `beforeMCPExecution`；Schema 待验证 |
| GitHub Copilot CLI | P1 | P1 | P0 | 独立 drop-in Hook 文件，已按 1.0.119 实测 |
| OpenCode | P1 | P1 | P0 | 生成的插件模块，已按 2.4.4 实测 |
| Cline CLI | P1 | P1 | P0 | 按事件生成 Hook 脚本，已按 3.0.76 实测 |
| Kiro CLI | P1 | P1 | P0 | 退出码契约，按文档实现（Schema 待验证） |
| VS Code / Windsurf / Claude Desktop / Antigravity / Hermes / ZCode / OpenClaw | 支持 | 支持 | 规划中 | Manifest 驱动的发现与监测 |
| 自建框架（LangChain、LangGraph、CrewAI、AutoGen、Langflow） | 支持 | 支持 | 规划中 | 由项目依赖元数据识别，不依赖进程名 |
| 容器形态（Dify、n8n…） | 支持 | 部分 | 规划中 | 只读 Docker API；行为受容器可见性限制 |

能力等级（`P0` / `P1` / `P2` / 规划中）按资产在控制台逐项展示，
部分支持的 Agent 不会看起来像被完全覆盖。

## CLI

```
agent-detector serve                                 启动控制台与决策服务
agent-detector scan [--active] [--json]              资产扫描（+ Agent 清单刷新）
agent-detector agents list | show <entity_id>        Agent 资产、实例、会话、保护状态
agent-detector assets [--scan-id N]                  组件资产（含 MCP / 模型服务）
agent-detector events [--source X] [--risk high]     行为事件
agent-detector alerts [--status open]                安全告警
agent-detector monitor --duration 60                 出站 LLM 调用观察（零合作）
agent-detector collect --mode sysmon --duration 60   系统行为采集
agent-detector replay <log> [--format tetragon]      离线回放 audit 日志或 Tetragon 导出
agent-detector behavior-analyze [--entity ID]        回填行为语义并重建行为链
agent-detector channels                              采集通道可用性体检
agent-detector audit-rules --watch-dir /path         打印 auditd 规则与安装命令
agent-detector tetragon                              Tetragon 通道状态与部署命令
agent-detector policy list | policy test --command … 策略清单与决策自查
agent-detector hooks status|plan|install|uninstall|snippet|doctor
agent-detector identity backfill|resolve <asset_id>  旧 ID → canonical 实体
agent-detector replay-evidence --scan-id N           重放已存观测，不重新采集
agent-detector maintain [--vacuum] [--json]          聚合回填 + 分来源清理 + 空间回收
agent-detector purge [--older-than-days N] [--all]   行为事件清理（分批、先聚合后删除）
```

## REST API

默认只监听 `127.0.0.1`；控制台契约见
[docs/web-console-contract.md](docs/web-console-contract.md)。

```
GET  /api/v1/overview                                   仪表盘汇总
GET  /api/v1/agents | /{id} | /{id}/mcp                 Agent 资产与详情
GET  /api/v1/agents/{id}/claims|coverage|relations      证据、覆盖与关系
POST /api/v1/discovery/scan                             发起扫描
GET  /api/v1/discovery/scan/status                      当前扫描是否在运行（刷新后仍可判断）
GET  /api/v1/events | /{id} | /events/stats | /events/timeseries | /events/stream
                                                        事件查询（游标）、趋势与 SSE
GET  /api/v1/agents/{id}/behavior-profile|behavior-chains|events
                                                        行为画像、跨源行为链与资产事件
GET  /api/v1/policies | PUT /{id} | POST /reload        策略查询与覆盖
POST /api/v1/policies/{id}/reset                        清除覆盖并回到 YAML 基线
GET  /api/v1/alerts | PATCH /{id}                       告警
GET  /api/v1/telemetry/status | /audit-rules            通道状态与 auditd 规则模板
POST /api/v1/telemetry/monitor/start|stop               出站连接观察
POST /api/v1/telemetry/behavior/start|stop              系统行为采集
GET  /api/v1/hooks | POST /{agent}/plan|install|uninstall|doctor Hook 管理（默认 dry-run）
GET  /api/v1/system | /api/v1/capabilities              环境信息与能力清单
GET  /api/v1/settings | PUT /api/v1/settings | /settings/retention | POST /settings/maintenance
                                                        运行时设置、保留策略与维护
GET  /api/v1/aibom/state | /topology | /dossier | /fs | /settings  AI-BOM 状态、拓扑、评估报告、目录选择与自动更新设置
POST /api/v1/aibom/setup | /scans                       准备工具链与离线库、启动后台 AI-BOM 扫描
POST /internal/v1/hooks/decide                          Hook 决策（内部控制接口，需 Token）
```

## 数据模型

- `scan_tasks` —— 扫描代次
- `entities` / `entity_keys` / `entity_aliases` / `entity_attributes` / `entity_locations` ——
  canonical 资产身份与属性
- `entity_snapshots` / `observations` / `claims` / `claim_evidence` —— 状态投影与证据账本
- `components` / `component_relations` —— 组件依赖图
- `mcp_config_refs` / `mcp_tool_snapshots` —— MCP 配置引用与工具能力哈希快照
- `agent_instances` / `agent_sessions` —— 运行实例与 Hook 会话
- `behavior_events` —— 统一行为事件，`source` 区分通道
- `behavior_rollups` —— 小时（30 天）与天（730 天）绝对值聚合，原始事件过期后趋势仍可回看
- `behavior_chains` / `behavior_chain_events` —— 派生的跨源行为链
- `process_births` / `endpoints` / `endpoint_bindings` —— 进程身份锚点与端点拓扑
- `security_policies` / `security_alerts` —— 策略覆盖与告警
- `coverage_scopes` / `coverage_scope_*` / `removal_candidates` —— 覆盖与缺席候选
- AI-BOM 结果不入 SQLite：每次扫描保存在 `<aibom 数据目录>/runs/<run_id>/` 下的 JSON
  （`aibom.cdx.json`、`aibom.ai.json`、`osv.json`、`radar_graph.json`、`risk_topology.json`、
  `redteam_dossier.json`、`scan_meta.json`），`latest.json` 指向最近一次成功扫描的拓扑与可选
  评估报告。

设计约束：

- 资产身份与 PID 无关；实例身份包含启动时间（Windows 会复用 PID）。
- 事件只存元数据与脱敏摘要：不含对话内容、文件内容与凭据原文。
- 原始事件短命、汇总结论长命：分来源保留默认 sysmon/auditd/tetragon 7 天、
  poll/netmon 30 天、native_hook 90 天；删除按批执行，且先把整小时写入 `behavior_rollups`。
  `observations` 按 `retention_class` 清理（raw_short 30 天 / summary_long 180 天 /
  evidence_audit 365 天），每个实体保留最新 30 个快照。
- 以上保留策略只覆盖本工具自己的数据库；Windows Sysmon 通道的 `.evtx` 文件
  不在其中，需在安装 Sysmon 时用 `wevtutil` 设循环覆盖与体积上限（见上文安装说明）。
- 版本信息一律带 `version_source`，无可靠来源输出 `UNKNOWN`。

V1.2 迁移后，旧的 `assets` / `asset_snapshots` / `evidence` / `agent_assets` /
`applications` / `application_components` 已删除，内容另存于
`data/backups/legacy-tables-*.json.gz`；`entity_aliases` 永久保留，作为历史事件 / 告警的只读 ID 桥。

## 配置

| 变量 | 含义 |
| --- | --- |
| `AGENT_DETECTOR_DB` | SQLite 数据库路径 |
| `AGENT_DETECTOR_AIBOM_DATA_DIR` | AI-BOM 模块数据根目录（默认 `<数据库目录>/aibom/`） |
| `AGENT_DETECTOR_HOST` / `_PORT` | 监听地址（默认 `127.0.0.1:8787`） |
| `AGENT_DETECTOR_HOOK_TOKEN` / `_HOOK_TOKEN_FILE` | 内部决策接口 Token |
| `AGENT_DETECTOR_HOOK_FAILURE_MODE` | `block`（fail-closed，默认）或 `allow`（审计放行） |
| `AGENT_DETECTOR_HOOK_TIMEOUT` | 决策超时 |
| `AGENT_DETECTOR_POLICY_DIR` / `_AGENTS_FILE` | 策略与 Agent 规则目录 |
| `AGENT_DETECTOR_MANIFESTS_DIR` / `_RULES_DIR` | 外部 Agent Manifest / 框架规则目录 |
| `AGENT_DETECTOR_SYSMON_CHANNEL` | Sysmon 事件通道 |
| `AGENT_DETECTOR_TETRA_LOG` | Tetragon JSON 导出文件（默认 `/var/log/tetragon/events.json`） |
| `AGENT_DETECTOR_AUDIT_LOG` | auditd 日志路径 |
| `AGENT_DETECTOR_RULES_DIR` / `_BEHAVIOR_RULES_DIR` | 框架规则与行为 / LLM 情报规则目录 |
| `AGENT_DETECTOR_ALERT_RISK_LEVEL` | 触发告警的最低风险等级 |
| `AGENT_DETECTOR_PROCESS_RESEED_SECONDS` | 事件丢失后的全量进程重校准周期 |
| `AGENT_DETECTOR_PROC_SNAPSHOT` / `_PROC_SNAPSHOT_MAX_AGE` | 进程注册表快照（0600 权限、argv 脱敏） |
| `AGENT_DETECTOR_COLLECTOR_STATUS` / `_COLLECTOR_STATUS_MAX_AGE` | 采集器健康文件，供跨进程读取真实计数 |
| `AGENT_DETECTOR_BEHAVIOR_*` | 抑制窗口、速率、保留、路径策略、是否存 argv、`IGNORE_PROC` |

完整列表见 [`src/agent_detector/infra/config.py`](src/agent_detector/infra/config.py)。

## 范围与安全限制

- 默认只监听 `127.0.0.1`；`/internal/v1/hooks/decide` 是内部控制接口，用 Token 鉴权，
  不要暴露到网络。
- Sysmon 的 Event ID 3（网络连接）默认关闭，需要按
  [configs/sysmon.xml](configs/sysmon.xml) 显式启用。
- Sysmon 文件事件不覆盖全部读写改名；auditd 需要 root 安装规则，工具只打印命令，不自动提权。
- 用户级 Hook 不具备不可篡改性（同权限用户可修改）；企业级需要托管配置、ACL 与策略签名。
- WSL2 内的 Agent 不在首期范围：发行版运行在子 PID namespace，auditd 不可用，
  Windows 侧 Hook 也不适用。
- 不执行被发现的 Agent、MCP stdio 启动命令或 Skill；不读取通信内容与文件内容。
- AI-BOM 只读取所选目录（含 `.mcp.json`、`.cursor/mcp.json`、`.vscode/mcp.json` 与
  `prompts/` 等 MCP 配置/Prompt 文件），不安装目标项目依赖、不执行项目代码，且不会持久化
  MCP 环境变量值或敏感参数；`/api/v1/aibom/fs`、`/setup`、`/scans` 与 `PUT /settings` 仅允许
  本机访问，模块不写核心数据库。

## 目录结构

```
src/agent_detector/
  contracts/     Layer 0：枚举、DTO、SPI Protocol、路径/脱敏、纯规则
  infra/         Layer 1：SQLite、Docker API、进程/文件/日志读取、配置、运行时设置
  domains/       Layer 2：identity、coverage、correlation、aggregation、discovery、monitoring、interception
  application/   Layer 3：container、queries、workflows（scan/replay/hook）、runtime、CLI
  console/       Layer 4：FastAPI 应用、CLI shim、已构建的 React 控制台（web/next）
  aibom/         独立 AI-BOM 风险拓扑模块（工具链、离线库、融合层、自动更新）
src/hook_bridge/ 仅标准库，位于 Agent 工具调用路径
frontend/        React 18 + TypeScript + Vite + TDesign 源码
configs/         Sysmon / Tetragon 配置与规则资产
docs/            架构、Hook、策略、规则、AI-BOM、分平台与分通道文档
scripts/         安装 / 卸载 / 前端构建 / OpenAPI 导出
```

## 文档

[架构](docs/architecture.md) · [分层重构](docs/architecture-refactor.md) ·
[V1.2 架构](docs/architecture-v1.2.md) · [AI-BOM](docs/ai-bom.md) ·
[Agent Manifest](docs/agent-manifest.md) ·
[Windows 环境](docs/windows.md) · [Hook](docs/hooks.md) · [策略](docs/policy.md) ·
[检测规则](docs/rules.md) · [网络调用观察](docs/behavior.md) ·
[系统调用监测](docs/syscall-monitoring.md) · [eBPF / Tetragon](docs/ebpf-monitoring.md) ·
[容器发现](docs/docker-discovery.md) · [MCP 扫描](docs/mcp-scanning.md) ·
[状态分类](docs/state-taxonomy-and-ui-plan.md) · [Web 控制台契约](docs/web-console-contract.md)

## 开发与测试

```bash
pytest -q      # 策略语义、适配器、安装器、决策接口、SSE、
               # 采集归一化、持久化、Web 契约
```

仅前端有改动时重新构建控制台：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-web.ps1
```

## 状态

Pre-1.0（`0.2.0`），Windows 优先。控制台与 API 已有文档与测试覆盖，但契约仍可能在
minor 版本间调整。仓库暂无 LICENSE 文件，再分发前请先补充。