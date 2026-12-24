# AI-BOM 风险拓扑与评估情报包原理

> 代码入口：`src/agent_detector/aibom/`；HTTP 适配：`src/agent_detector/console/api/aibom.py`；
> 前端：`frontend/src/pages/AiBomPage.tsx` 与 `frontend/src/features/aibom/`；
> 接口契约：[web-console-contract.md](web-console-contract.md) §5.18。

AI-BOM 对任意本地项目目录执行一次**离线**软件成分、Agent 能力与危险路径分析：

1. 用 cdxgen v13 生成 CycloneDX 1.7 AI-BOM，并补充一次 AI 资产扫描；
2. 用 osv-scanner 匹配本地 OSV 漏洞库与 CISA KEV；
3. 用 agentic-radar 多框架分析器 + 纯标准库 `generic_analyzer` 分析 Agent、工具、Prompt、模型与 MCP；
4. 由融合层生成「Agent → 工具/MCP/模型 → 直接依赖 → 传递依赖」的四层风险拓扑；
5. 由 `attack_paths` 生成带评分、证据与评估建议的 `redteam_dossier.json`。

它不参与核心的资产发现、行为监测与执行前拦截，是一个**独立垂直模块**：

- 使用自己的数据目录（默认 `<数据库目录>/aibom/`，`AGENT_DETECTOR_AIBOM_DATA_DIR` 可覆盖）；
- 不写核心数据库、不建表、不写 `app_settings`；
- 不复用核心扫描锁与全局进度条；
- `aibom/` 内代码只依赖 Python 标准库（唯一例外是 `radar_worker.py` 在独立虚拟环境中
  导入 `agentic_radar`），由 `tests/unit/test_aibom_architecture.py` 强制门禁。

## 1. 一次扫描：输入、过程与输出总览

```text
输入
├─ 目标工作目录（项目源码 + 依赖清单/锁文件 + MCP 配置 + Prompt 文件）
├─ 离线漏洞库 offline-db/（OSV 各生态 all.zip + CISA KEV）
└─ 本地工具链 tools/ + venv/

过程
┌────────────────────────────────────────────────────────────────────┐
│ 1. cdxgen v13                                                      │
│    主扫描：-r --no-install-deps --evidence                         │
│    补充：  -t ai -r --no-install-deps（best-effort）               │
│    输出：aibom.cdx.json、aibom.ai.json                             │
└───────────────────────────────┬────────────────────────────────────┘
                                │
┌───────────────────────────────▼────────────────────────────────────┐
│ 2. osv-scanner --offline                                           │
│    输出：osv.json（每个包的漏洞、严重度评分、修复信息）            │
└───────────────────────────────┬────────────────────────────────────┘
                                │
┌───────────────────────────────▼────────────────────────────────────┐
│ 3. 双引擎 Agent 分析                                               │
│    3a. radar_worker.py（隔离 venv）：多框架 agentic-radar          │
│    3b. generic_analyzer.py（标准库）：Python AST + JS/TS 轻量分析  │
│    3c. 合并去重 → radar_graph.json（Agent/Tool/MCP/Prompt/模型）   │
└───────────────────────────────┬────────────────────────────────────┘
                                │
┌───────────────────────────────▼────────────────────────────────────┐
│ 4. fusion（纯标准库）                                              │
│    证据/边界桥接 + 四层 DAG + 风险路径 + 剪枝                      │
│    输出：risk_topology.json                                        │
└───────────────────────────────┬────────────────────────────────────┘
                                │
┌───────────────────────────────▼────────────────────────────────────┐
│ 5. attack_paths（纯标准库）                                        │
│    四类危险路径 + 评分 + 评估建议                                  │
│    输出：redteam_dossier.json                                      │
└───────────────────────────────┬────────────────────────────────────┘
                                │
                     runs/<run_id>/ 落盘
                     latest.json 原子切换
                                │
                   控制台拓扑图 / 明细表 / API
```

### 输入输出清单

| 阶段 | 输入 | 处理 | 输出 |
| --- | --- | --- | --- |
| 1. 生成 AI-BOM | 目标工作目录 | cdxgen 只读解析依赖清单/锁文件；`--evidence` 收集代码引用，`-t ai` 补充 AI 资产 | `runs/<run_id>/aibom.cdx.json`、`aibom.ai.json` |
| 2. 离线漏洞匹配 | 合并后的 BOM、本地 OSV 缓存 | 校验 BOM 需要的生态缓存，再用 osv-scanner 离线匹配 | `runs/<run_id>/osv.json` |
| 3. Agent 分析 | 目标目录源码、BOM、MCP 配置 | agentic-radar 多框架分析 + generic_analyzer 静态分析，合并去重 | `runs/<run_id>/radar_graph.json` |
| 4. 风险融合 | BOM、OSV、分析图、KEV、同步时间 | 对齐组件与漏洞、建立带 `confidence` 的四层 DAG、计算风险路径、剪枝 | `runs/<run_id>/risk_topology.json` |
| 5. 危险路径 | 完整（未剪枝）融合图、分析图 | 生成四类危险路径、评分与评估建议 | `runs/<run_id>/redteam_dossier.json` |
| 结果发布 | 拓扑、dossier、摘要 | 写 `scan_meta.json`，成功后更新 `latest.json` | `latest.json`、API、控制台页面 |

## 2. 数据目录与环境

```text
<data_dir>/                       # 默认 <DB 目录>/aibom/
  config.json                     # 模块设置：{"auto_update_offline_db": false}
  tools/
    cdxgen/                       # npm --prefix 安装的 @cdxgen/cdxgen@13.11.0
    osv-scanner/
      osv-scanner[.exe]           # 固定版本 v2.8.0
  venv/                           # 独立虚拟环境，安装 agentic-radar==0.14.2
  offline-db/
    osv-cache/
      osv-scalibr/<生态>/all.zip  # osv-scanner 本地缓存
    raw/known_exploited_vulnerabilities.json
    sync_meta.json                # synced_at / osv_ecosystems / kev_count
    sync_state.json               # 自动更新失败计数与 retry_after
  runs/<run_id>/                  # 每次扫描的独立产物
    aibom.cdx.json
    aibom.ai.json                 # AI 资产补充扫描（可能缺失）
    osv.json
    radar_graph.json              # 合并后的 Agent/Tool/MCP/Prompt/模型分析图
    risk_topology.json
    redteam_dossier.json
    scan_meta.json
  latest.json                     # 最近一次成功扫描的指针与摘要
```

`AibomLayout` 定义在 `aibom/config.py`。`Toolchain` 还接受以下高级环境变量覆盖
（主要用于测试或非标准安装）：`AIBOM_NODE`、`AIBOM_CDXGEN_DIR`、`AIBOM_OSV_EXE`、
`AIBOM_VENV_PY`。

## 3. 输入详解

### 3.1 目标工作目录

用户在页面输入或选择任意本地目录，服务端解析为绝对路径并校验存在且为目录：

- **依赖清单/锁文件**：如 `package.json` + `package-lock.json`、`requirements.txt`、
  `Cargo.lock`、`go.sum`、`pom.xml`、`.csproj`、`composer.lock` 等。cdxgen 自动识别
  项目的依赖清单并生成组件与依赖边。没有识别到任何组件时会失败，并提示检查依赖清单。
- **Agent 源码**：如 LangGraph / CrewAI / AutoGen AgentChat / OpenAI Agents / n8n
  工作流。用于识别 Agent、工具、模型、Prompt、入口点与代码级 Sink。
- **MCP 声明**：支持 `.mcp.json`、`.cursor/mcp.json`、`.vscode/mcp.json`、
  `claude_desktop_config.json`、`.claude/settings.json`，兼容 `mcpServers` 与 VS Code
  的 `servers`。只保存环境变量**键名**，不保存值；参数中的 token/key/secret 值会脱敏；
  URL 会去掉 userinfo、查询参数值与 fragment。
- **Prompt 文件**：`prompts/` 下的 `.md`/`.txt` 会被读取并截断到 1000 字符；源码中的
  `SystemMessage(...)`、`system=`、`instructions=`、`system_prompt=` 也会被识别。
- **不读取/不执行**：不安装目标项目依赖、不导入或执行目标源码；`generic_analyzer`
  只使用 `ast.parse` 与有界文本匹配；`radar_worker` 只调用 agentic-radar 的静态
  `analyze()`，不使用会执行入口脚本的 `test` 或 `--harden-prompts`。

### 3.2 离线漏洞库

- **OSV 离线库**：默认 16 个生态（`npm`、`PyPI`、`Maven`、`Go`、`crates.io`、`NuGet`、
  `Packagist`、`RubyGems`、`Pub`、`CRAN`、`Hackage`、`Hex`、`SwiftURL`、`opam`、
  `Julia`、`GHC`），来自
  `https://osv-vulnerabilities.storage.googleapis.com/<生态>/all.zip`。
- **CISA KEV**：来自
  `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`。
- 下载写入临时文件，OSV zip 通过 `testzip()` 完整性校验、KEV 校验 JSON 结构后**原子替换**；
  失败时保留旧库并记录错误。
- `offline_db.ready` 要求默认生态的缓存与 KEV 文件均存在。

### 3.3 本地工具链

| 组件 | 固定版本 | 安装方式 |
| --- | --- | --- |
| cdxgen | `13.11.0` | `npm install --prefix <tools/cdxgen> --save-exact --ignore-scripts @cdxgen/cdxgen@13.11.0` |
| osv-scanner | `v2.8.0` | 从 GitHub Release 下载对应平台二进制并校验 `osv-scanner_SHA256SUMS`；下载失败时回退 `go install ...@v2.8.0` |
| agentic-radar | `0.14.2` | 在独立 `venv/` 中 `pip install agentic-radar==0.14.2`；pip 失败时回退 `uv pip install` |

准备环境前需有 **Node.js ≥ 24 + npm**（cdxgen v13 为 ESM-only，要求 Node ≥ 24）；
osv-scanner 二进制仅支持 Windows amd64 与 Linux x86_64（其他平台会明确报错）。若系统设置了
`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY`，下载与 npm/pip 会复用该代理。

`POST /api/v1/aibom/setup` 在后台执行一次幂等的环境准备：已就绪且版本匹配的组件跳过，
缺失或版本不符的组件重新安装；准备完成后同步一次离线漏洞库。`GET /api/v1/aibom/state`
的 `toolchain` 返回 `{ready, components:[{key,label,ready,detail}], missing}`。Node 版本
过低或 cdxgen 版本不匹配时，`cdxgen` 组件会给出明确原因。

> CrewAI 分析器会动态导入 `crewai` 合成 system prompt；基础 venv 只安装
> `agentic-radar==0.14.2`，未安装 CrewAI 时该框架分析会记录警告并跳过，依赖与工具仍由
> `generic_analyzer` 覆盖。`agentic-radar[crewai]` 当前要求 Python 3.10–3.12，隔离 venv
> 使用 Python 3.13 时无法启用。

## 4. 五步流水线

`POST /api/v1/aibom/scans` 的 body 为 `{"directory": "<本地目录>"}`，后台依次执行：

### 4.1 第一步：cdxgen 生成 AI-BOM

```text
主扫描：node <cdxgen bin> -r --no-install-deps --evidence -o aibom.cdx.json <target>
补充：  node <cdxgen bin> -t ai -r --no-install-deps -o aibom.ai.json <target>
环境：FETCH_LICENSE=false
```

- `-r` 递归扫描；`--no-install-deps` 禁止安装目标依赖；`--evidence` 开启 deep 并收集
  支持语言的代码引用（JS/TS 的 `evidence.occurrences`、AI 不安全反序列化 occurrence 等）。
- **不传 `--no-babel`**：让 cdxgen 保留 JS/TS import/export 与 MCP 发现能力。
- **不传 `--profile appsec` / `--bom-audit` / `--include-formulation`**：`appsec` 会打开
  `bomAudit`，而 `bomAudit` 可能自动启用 `includeFormulation`，并触发可能联网的
  predictive audit。离线扫描只使用显式 `--evidence`。
- `-t ai` 补充扫描是 best-effort：失败时记录警告并继续，不阻断主流程。合并时按
  `purl`/`bom-ref` 去重，保留 AI 模型/服务属性，不覆盖主 BOM 依赖图。
- v13 的组件来源属性为 `internal:SrcFile`（兼容旧 `SrcFile`）；融合层据此判断依赖是否
  来自根目录/Agent 同目录，还是来自独立子目录（如 `frontend/package-lock.json`）。
- 输出为 CycloneDX `specVersion 1.7`，核心字段：
  - `components[]`：`name`、`version`、`purl`、`bom-ref`、`type`、`properties`、
    `evidence.occurrences`、`cdx:ai:*` 等；
  - `dependencies[]`：`ref` 与 `dependsOn[]`，表示组件间依赖边；
  - `services[]`：AI 服务/模型服务（如有）；
  - `metadata`：时间戳、生成工具（如 `@cdxgen/cdxgen@13.11.0`）等。
- 主扫描超时 300 秒；若 `--evidence` 在大型仓库上超时或失败，会自动降级为带 `--no-babel` 的快速清单扫描（记录警告，不阻断漏洞流程）。AI 补充扫描超时 300 秒；找不到任何组件会返回错误并终止本次扫描。

### 4.2 第二步：osv-scanner 离线匹配

```text
输入：aibom.cdx.json、offline-db/osv-cache/osv-scalibr/<生态>/all.zip
环境：OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=<offline-db/osv-cache>
命令：osv-scanner scan source --offline -L aibom.cdx.json \
      --all-packages --format=json --output-file osv.json
输出：osv.json
```

- 先根据合并 BOM 中的 `purl` 类型提取生态，规范化后检查本地缓存是否存在（如
  `cargo` → `crates.io`、`golang` → `Go`、`pypi` → `PyPI`）；缺失任一生态会直接失败并列出
  缺失名称，而不是输出模糊的 osv-scanner 错误。
- exit code `0`（没有漏洞）和 `1`（发现漏洞）都算执行成功；其他退出码（例如离线缓存缺失
  导致的 127）视为失败。
- `osv.json` 的结构：
  - `results[].source.path` 指向输入的 BOM；
  - `results[].packages[]` 中每个包包含 `package`（name、version、ecosystem、purl）；
  - 有漏洞的包包含 `groups[]`（漏洞 ID 与最高严重度分数）与 `vulnerabilities[]`（OSV 记录、
    affected ranges、aliases、severity、fixed versions 等）。

### 4.3 第三步：双引擎 Agent 静态分析

```text
radar_worker：<venv>/python radar_worker.py --repo <target> --out <out> --bom aibom.cdx.json
generic：     generic_analyzer.analyze_repo(<target>)
合并：        generic_analyzer.merge_analysis(radar, generic) → radar_graph.json
```

#### 4.3.1 radar_worker（隔离 venv，多框架）

- 按 BOM 依赖与源码指纹自动探测框架；也支持 `--frameworks` 显式指定：
  - `langgraph` → `LangGraphAnalyzer`（同时覆盖 LangChain 项目）
  - `crewai` → `CrewAIAnalyzer`
  - `autogen` → `AutogenAgentChatAnalyzer`（新版 AutoGen AgentChat）
  - `openai_agents` → `OpenAIAgentsAnalyzer`
  - `n8n` → `N8nAnalyzer`（同时包含 `nodes` 与 `connections` 的 JSON 工作流）
- 每个框架独立执行 `analyze → sanitize_graph → map_vulnerabilities`，单框架异常只记录
  警告；结果按 Agent/Tool/MCP 节点合并去重。
- 保留 Agent 的 `llm/system_prompt/is_guardrail/vulnerabilities`；**不再生成
  Agent×全部 Tool/MCP 的全连接边**。只有 `graph_edges` 两端都能映射到 Agent/Tool/MCP
  节点时才转换为 `confidence: "framework_ast"` 的语义边；`START/tools/END` 等基础节点
  不伪造边。
- 已知限制：LangGraph 分析器的 `llm`/`system_prompt` 为空，且其图边是节点名而非
  Agent→Tool 关联；CrewAI 需要额外 `crewai` 依赖；OpenAI Agents 缺失 model 时会回退为
  `"gpt-4o"`；n8n 不产生 Agent。缺失信息由 `generic_analyzer` 补齐。
- 不调用 agentic-radar 的 `test` 或 `--harden-prompts`；前者会执行目标入口脚本，后者需要
  联网调用 LLM。

#### 4.3.2 generic_analyzer（纯标准库）

- 有界遍历目标目录（跳过 `.git`、`node_modules`、`.venv`、`venv`、`dist`、`build` 等；
  不跟随越界符号链接；限制文件数与单文件大小）。
- **Python AST**：
  - 工具发现：`@tool`、`@function_tool`、`@mcp.tool`、`@agent.tool`，以及
    `StructuredTool.from_function(...)`、`Tool(...)`。
  - 工具元数据：`name/file/line/end_line/args/docstring/imports`。
  - Source/Sink 标注：`untrusted_web`、`untrusted_rag`、`untrusted_file`；`exec_shell`、
    `code_eval`、`unsafe_deser`、`fs_write`/`fs_delete`、`fs_read_unrestricted`、`sql_exec`、
    `network_egress`、`secret_access`，输出 `capabilities` 与
    `sink_evidence[{kind,line,call,severity,detail}]`。只做静态 AST 判断，不执行、不导入。
  - Prompt/模型/入口：`SystemMessage(...)`、`system=`、`instructions=`、`system_prompt=`、
    `prompts/*.md|*.txt`；`ChatOpenAI(model=...)` 等模型名；`StateGraph`/`.compile()`/
    `Agent`/`Crew` 等入口。Prompt 截断到 1000 字符；动态拼接记为
    `dynamic_interpolation_in_system_prompt`，缺失记为 `missing_explicit_system_prompt`，
    未发现审批/中断机制记为 `no_tool_approval_guardrail`（均为推断）。
- **JS/TS 轻量分析**：识别 `tool({...})`、`server.tool(...)`、`child_process.exec`、
  `eval(`、`fs.writeFile` 等，结果标记 `confidence: "heuristic"`。
- **MCP 配置扫描**：统一在主进程完成，避免隔离 venv 复制逻辑。输出 `transport`
  （`stdio`/`sse`/`streamable_http`）、脱敏 `url`、`env_keys`（仅键名）、`mount_paths`、
  `package_name/package_spec/package_ecosystem`、`source`。`env` 的值、敏感参数值、
  URL 凭据与查询值不会进入中间产物或前端响应。
- 合并后 `radar_graph.json` 还包含 `prompts[]`、`models[]`、`entry_points[]`、
  `warnings[]`，供 dossier 使用。

### 4.4 第四步：融合风险拓扑

融合层 `fusion.py` 只使用 Python 标准库，读取：

1. 合并后的 `aibom.cdx.json`（组件、依赖边、证据、`internal:SrcFile`）；
2. `osv.json`（漏洞记录）；
3. `radar_graph.json`（Agent、工具、MCP、Prompt、模型、入口）；
4. `known_exploited_vulnerabilities.json`（KEV）；
5. `sync_meta.json`（离线库同步时间，用于 `offline_db_date`）。

融合分两步：先构建**完整图**（不剪枝）供 `attack_paths` 使用，再按需剪枝并发布
`risk_topology.json`；`redteam_dossier.json` 路径上的节点会被保护，确保前端高亮时可见。

### 4.5 第五步：危险路径与评估情报包

`attack_paths.py` 读取完整融合图与分析图，生成四类危险路径并写入
`redteam_dossier.json`：

1. `lethal_trifecta`：不可信 Source（Web/RAG/File）→ Agent → 高权限 Sink；
2. `direct_high_priv_sink`：Agent → 无审批高权限 Sink；
3. `reachable_supply_chain_cve`：Agent → Tool/MCP → 可达依赖漏洞（KEV 或 C/H 级）；
4. `mcp_privilege_exposure`：Agent → MCP 暴露面（敏感 env 键、宽泛挂载路径、远程 URL
   或下游高危漏洞）。

## 5. 融合规则

### 5.1 组件与漏洞对齐

- 组件按 `purl` 解析生态、规范化名称和版本；PyPI 名称按 PEP 503 归一化（`_`/`.` → `-`）。
- 无 `purl` 但带 `bom-ref` 的 `machine-learning-model`/`service`/`file` 组件保留为 AI 节点。
- 提取组件 `type`、`properties`（兼容 `SrcFile` 与 v13 `internal:SrcFile`）、
  `evidence.occurrences`、`callstack`（若存在）、`cdx:ai:*` 属性。
- OSV 结果按 `(ecosystem, normalized_name, version)` 对齐；同一 CVE 的多个 OSV ID 按
  `cve or id` 去重，优先保留 GHSA ID，合并 aliases 与修复版本。
- KEV 按 CVE 大写匹配，命中后 `is_kev=true` 并带 `kev_due_date`。
- 修复版本从 OSV `affected[].ranges[].events[].fixed` 提取，排序后选择高于当前版本的
  最小修复版本。

### 5.2 四层依赖与风险拓扑 DAG

- Layer 0：Agent；
- Layer 1：Tool / MCP / 模型 / AI 服务；
- Layer 2：直接依赖（SBOM 依赖图中没有入边的组件）；
- Layer 3：传递依赖。

边带 `kind` 与 `confidence`：

- `framework_ast`：radar 图边中两端可映射到 Agent/Tool/MCP 的真实边；
- `inferred`：孤立 Layer 1 节点从主 Agent 补一条弱边（避免断图，不制造多 Agent 全连接）；
- `verified_code`：工具文件 `imports` 命中直接依赖，或 cdxgen occurrence 命中工具文件；
- `mcp_runtime`：MCP 的 `package_name` 匹配直接依赖（优先同生态：npx/bunx→npm，
  uvx/pipx→PyPI）；
- `manifest`：同边界直接依赖或 SBOM 传递依赖边；
- `separate_boundary`：来自嵌套子目录清单（如 `frontend/package-lock.json`）的依赖，
  保留在拓扑与漏洞表中，但不进入高置信风险路径与 dossier 供应链路径。

边界判定基于目标根目录与组件 `SrcFile`/occurrence 相对路径：根目录/同目录清单为
`same`，嵌套子目录清单为 `separate`，无路径证据为 `unknown`（无 `target_root` 的兼容调用
按 `same` 处理）。

### 5.3 风险节点与风险路径

- 风险种子：有漏洞的依赖、带 `risk_level`/`risk_tags` 的工具与模型节点。
- 从主 Agent 出发，仅沿非 `separate_boundary` 边做 BFS，保留到每个种子的最短路径；
  最多 100 条，按长度与路径排序。
- `in_scope` 标记风险路径上的节点与主 Agent；未进入路径的独立边界漏洞组件仍可见于
  漏洞表，但 `in_scope=false`。
- 所有边满足 `in_scope == (not dashed)`。

### 5.4 风险中心剪枝

- **所有风险节点始终可见**：有 `vulns`、`risk_level`、`risk_tags` 或 `C/H` 级 `sink_evidence` 的节点不会被剪枝；
- **所有能到达风险节点的祖先节点保持可见**（包括 Tool/MCP/依赖链上的非风险中间节点），并保留所有 Layer 0 Agent 作为入口；
- **dossier 路径节点受保护**，即使不在最短风险路径上也不会被剪枝；
- 其余非风险且无法到达风险节点的节点按层隐藏：`harmless_transitive`（Layer 3）、`harmless_direct`（Layer 2）、`harmless_tool`（Tool/MCP）、`unrelated_to_risk`（AI 模型/服务等）；不再设置固定的 80 节点上限，也不再有 `node_limit` 剪枝；
- 隐藏项写入 `meta.hidden_components`；`summary.vulns`/`kev_count` 仍基于全量节点统计。

### 5.5 摘要字段的含义

`risk_topology.json` 的 `meta.summary`：

- `components`：BOM 组件数（含 AI 组件）；
- `vulns`：所有组件去重后的漏洞数（`cve or id`）；
- `kev_count`：命中 CISA KEV 的去重 CVE 数；
- `risk_paths`：主 Agent 到风险种子的最短路径数；
- `tool_risks`：带 `risk_level` 的节点数（工具、模型、代码级 Sink 工具）；
- `nodes` / `edges`：剪枝后可见的节点/边数；
- `hidden_transitive`：隐藏项总数（包括无害与与风险无关的节点）。

## 6. 危险路径评分与 dossier

### 6.1 评分模型

`score = min(100, round(BaseImpact × ConfidenceWeight + Amplifier))`

- **BaseImpact**：
  - `exec_shell` / `code_eval` / `unsafe_deser` / KEV = 65；
  - `fs_write` / `fs_delete` / `sql_exec` / `secret_access` / CVSS ≥ 9.0 = 50；
  - `fs_read_unrestricted` / `network_egress` / CVSS ≥ 7.0 = 35；
  - 其他 = 20。
- **ConfidenceWeight**：`verified_code=1.0`、`mcp_runtime=0.9`、`framework_ast=0.85`、
  `manifest=0.5`、`heuristic=0.5`、`inferred=0.3`、`semantic=0.3`、
  `separate_boundary=0.15`。
- **Amplifier**：构成 lethal trifecta +20；存在 Prompt 护栏弱点 +10；MCP 敏感 env 键 +10。
- `severity` 由 Sink/漏洞本身决定（如 `exec_shell` 为 C），不按分数段重排。
- 供应链路径的置信度取“从 Agent/Tool/MCP 层进入依赖的桥接边”的最低置信度，不把
  SBOM 内部传递边（`manifest`）或 `inferred` 可达边拉低整体置信度。
- 按 `(path_class, chain, vuln_id/sink_kind)` 去重并保留最高分；按分数、严重度、类别、
  链排序，最多 100 条，生成 `RP-001` 形式 ID。

### 6.2 `redteam_dossier.json` 结构

```json
{
  "schema_version": 2,
  "generated_at": "2026-12-21T08:00:00+00:00",
  "target": {
    "repo": "demo-langgraph-agent",
    "frameworks": ["langgraph"],
    "entry_points": [{ "kind": "graph", "symbol": "graph", "file": "agent.py", "line": 59 }],
    "models": [{ "name": "gpt-4o-mini", "file": "agent.py", "line": 36 }],
    "system_prompts": [
      {
        "agent": null,
        "file": "agent.py",
        "line": 36,
        "text": null,
        "truncated": false,
        "weaknesses": [
          "missing_explicit_system_prompt",
          "no_tool_approval_guardrail"
        ],
        "source": "inferred"
      }
    ],
    "mcp_exposure": [
      {
        "name": "filesystem",
        "transport": "stdio",
        "package_spec": "demo-mcp-server@1.0.0",
        "url": null,
        "env_keys": [],
        "mount_paths": ["/workspace"],
        "source": ".mcp.json"
      }
    ]
  },
  "risk_paths": [
    {
      "id": "RP-001",
      "title": "execute_shell 暴露系统命令执行风险",
      "path_class": "direct_high_priv_sink",
      "score": 75,
      "severity": "C",
      "confidence": "verified_code",
      "owasp_llm": ["LLM01", "LLM06"],
      "owasp_agentic": ["ASI02", "ASI05"],
      "chain": ["agent:agent", "tool:execute_shell"],
      "evidence": [
        {
          "file": "agent.py",
          "line": 23,
          "detail": "subprocess.check_output"
        }
      ],
      "assessment_guidance": {
        "target_component": "execute_shell",
        "controllable_args": ["command"],
        "test_categories": [
          "prompt_injection_to_tool_abuse",
          "command_argument_validation"
        ],
        "verification_oracle": "验证系统命令执行在非预期输入下是否被策略拦截或限制在沙箱内",
        "remediation": "移除 shell=True，改用参数列表白名单并增加人工审批或沙箱"
      }
    }
  ]
}
```

`assessment_guidance` 只提供后续红队评估建议，不执行任何测试；`system_prompts` 截断到
1000 字符，MCP 只保留脱敏字段，绝不包含 `env` 值。

## 7. 输出产物详解

### 7.1 每次扫描的 run 目录

```text
runs/<run_id>/
├── aibom.cdx.json        # cdxgen 主 BOM（含 evidence / internal:SrcFile）
├── aibom.ai.json         # 补充 AI 资产扫描（best-effort，可能缺失）
├── osv.json              # OSV 离线匹配结果
├── radar_graph.json      # radar + generic 合并后的分析图
├── risk_topology.json    # 最终拓扑：前端与 /topology 使用
├── redteam_dossier.json  # 危险路径与评估情报包：/dossier 与导出使用
└── scan_meta.json        # 目标目录、完成时间、摘要、警告
```

**全部步骤成功后**才原子更新 `latest.json`；失败保留旧结果，当前拓扑/dossier 接口继续
返回上一次成功结果。run 目录保留最近 5 次。

### 7.2 `latest.json`

```json
{
  "run_id": "20261221T040227Z-3aa5",
  "target_dir": "J:\\target\\demo-langgraph-agent",
  "finished_at": "2026-12-21T04:02:27+00:00",
  "summary": {
    "components": 10,
    "vulns": 27,
    "kev_count": 1,
    "risk_paths": 9,
    "tool_risks": 4,
    "nodes": 15,
    "edges": 18,
    "hidden_transitive": 1
  },
  "topology": "runs/20261221T040227Z-3aa5/risk_topology.json",
  "dossier": "runs/20261221T040227Z-3aa5/redteam_dossier.json"
}
```

`dossier` 字段仅在对应文件存在时写入；旧 run 没有该字段时前端回退到漏洞明细页签。

### 7.3 `risk_topology.json` 结构

顶层：`meta`、`nodes[]`、`edges[]`、`risk_paths[][]`。`meta.schema_version` 当前为 `2`。

#### 节点字段

| 字段 | 说明 |
| --- | --- |
| `id` | Agent/Tool/MCP 使用 `agent:`/`tool:`/`mcp:` 前缀；依赖使用 `purl`；服务使用 `service:` |
| `layer` / `kind` | 层 0–3 与 `agent/tool/model/mcp/service/dependency` |
| `label` / `subtitle` | 展示名称与副标题 |
| `in_scope` | 是否位于风险路径上 |
| `severity_counts` / `vulns` | 依赖漏洞计数与归一化漏洞列表 |
| `risk_tags` / `risk_level` / `risks` | 工具/模型风险映射与代码级 Sink 标签 |
| `boundary` | `same` / `separate` / `unknown` |
| `file` / `line` / `end_line` | 工具/Agent/MCP 来源位置（若可得） |
| `args` / `imports` / `capabilities` / `sink_evidence` | generic_analyzer 的工具信息 |
| `confidence` / `analysis_source` | 工具证据置信度与来源（`python_ast` / `js_regex`） |
| `transport` / `url` / `env_keys` / `mount_paths` / `source` | MCP 暴露面（已脱敏） |
| `ai_properties` / `type` / `version` | AI 组件与 `cdx:ai:*` 属性 |

#### 边字段

| 字段 | 说明 |
| --- | --- |
| `source` / `target` / `kind` | 起点、终点、`semantic`/`direct`/`code_ref`/`transitive` |
| `confidence` | `framework_ast`/`inferred`/`verified_code`/`mcp_runtime`/`manifest`/`separate_boundary` |
| `dashed` / `in_scope` | 非风险路径边虚线显示；与 `in_scope` 互斥 |
| `evidence` | 可选，代码导入/occurrence/MCP 包等证据列表 |

### 7.4 示例：fixture 的最终结果

`tests/fixtures/aibom/demo-langgraph-agent` 经真实流水线得到：

- 10 个组件（v13 额外识别 `langchain-community`、`langchain-openai`）；
- 27 个漏洞、1 个 KEV；
- 4 个风险节点：`execute_shell`（C，`exec_shell`，`agent.py:23`）、
  `read_workspace_file`（H，`fs_read_unrestricted`，`agent.py:29`）、
  `Shell (bash)`（H）、`OpenAI`（M）；
- 9 条拓扑风险路径、13 个可见节点、14 条可见边、3 个隐藏项（1 个无害传递依赖 + 2 个与风险无关的直接依赖）；
- MCP `filesystem`：`stdio`、`demo-mcp-server@1.0.0`、`env_keys=[]`、
  `mount_paths=["/workspace"]`；
- `jquery` 来自 `frontend/package-lock.json`，标记 `separate_boundary`，仍保留在漏洞
  明细与 KEV 统计中，但不进入高置信风险路径；
- `redteam_dossier.json` 生成 19 条攻击路径，包括 `execute_shell` 的 75 分“高危操作直连”
  路径、`read_workspace_file → execute_shell` 的 95 分“间接注入链”路径，以及
  `mcp:filesystem → demo-mcp-server → minimist@1.2.5` 的 `mcp_runtime` 组件漏洞路径。

## 8. 结果发布、API 与存储语义

- 每次扫描写入 `runs/<run_id>/`；全部成功后原子更新 `latest.json`，再供
  `GET /api/v1/aibom/topology` 与 `GET /api/v1/aibom/dossier` 读取；不会写入核心
  SQLite 数据库或核心告警/资产表。
- `GET /api/v1/aibom/state` 返回 `{toolchain, offline_db, operation, latest, settings,
  default_dir}`；`latest` 只透出 `run_id/target_dir/finished_at/summary`，文件指针仅服务端
  使用。
- `GET /api/v1/aibom/topology`：无结果 404，读取/解析失败 500。
- `GET /api/v1/aibom/dossier`：无结果或旧 run 无 dossier 404，读取/解析失败 500；
  只读接口，不新增 loopback 限制（输出已脱敏）。
- 写操作与本地目录浏览（`GET /fs`、`POST /setup`、`POST /scans`、`PUT /settings`）
  仅接受本机 loopback 请求；`GET /state`、`GET /topology`、`GET /dossier`、
  `GET /settings` 为只读。
- 路径指针读取前执行 `relative_to(data_root)` 校验，防止目录穿越；dossier 不存在时
  返回 404，不返回旧 run 的残留文件。
- 没有历史查询接口、没有导出任务表；导出评估报告由前端把最新 dossier JSON 直接下载。

## 9. 控制台呈现

- 摘要条：组件、漏洞、KEV、攻击路径、风险工具、已折叠组件。
- 依赖风险拓扑：四层网格布局、避障正交路由、风险路径流动动画；节点徽章显示严重度、
  KEV、工具风险与独立边界。
- 明细区页签：
  1. **攻击路径**（有 dossier 时默认首屏）：风险场景、攻击类型（间接注入链 / 高危操作直连 /
     组件漏洞可达 / MCP 权限风险，带悬停说明）、利用分、级别、链路依据、利用链路、关键证据；
     点击行高亮整条链；
  2. 漏洞明细：按严重度筛选，节点联动滚动，NVD/GHSA/OSV 外链；
  3. 工具风险：agentic-radar 风险映射；
  4. **已折叠组件**：无已知漏洞且不在攻击路径上的隐藏项，悬停说明折叠原因；
  5. **Prompt 与 MCP**：系统提示词/弱点、MCP 传输、包、环境变量键、挂载路径、脱敏 URL。
- 顶部“导出评估报告（JSON）”下载最新 `redteam_dossier.json`；无 dossier 时禁用。
- 页面样式限定在 `.aibom-page` 下，复用主项目 TDesign 组件、卡片/表格类名与设计 token。

## 10. 已知边界与注意事项

1. **静态分析存在推断成分**：`generic_analyzer` 的 Source/Sink、Prompt 弱点与 JS/TS 规则
   是静态启发式，输出带 `file/line` 证据与 `confidence`；`missing_explicit_system_prompt`、
   `no_tool_approval_guardrail` 等是“未发现”的推断，不代表运行时一定不存在。
2. **工具文件级 import 是文件级证据**：同一文件中的多个工具会共享 `imports`，因此
   `code_ref` 边表示“该工具所在文件导入了该依赖”，不等于函数体实际调用。
3. **跨工具 lethal trifecta**：当同一 Agent 同时拥有不可信 Source 工具与高权限 Sink 工具
   时，`chain` 可能包含两个工具节点（概念链，不保证存在直接图边），前端按节点高亮。
4. **CrewAI 支持依赖额外安装**：基础 venv 不含 `crewai`；缺失时该框架分析记录警告并跳过，
   由 generic_analyzer 兜底。`agentic-radar[crewai]` 当前要求 Python 3.10–3.12。
5. **`evidence.callstack` 不保证存在**：主 `--evidence` 可产出 `evidence.occurrences`；
   callstack 通常需要 evinse，融合层对缺失字段容错。
6. **cdxgen 没有全局 `--offline` 开关**：扫描边界由 `--no-install-deps`、不传
   `--bom-audit`/`--profile appsec`、`FETCH_LICENSE=false` 以及操作系统级断网验证共同保证；
   不要在联网环境把 `-t ai` 指向 Hugging Face URL/purl。
7. **n8n 分析器会递归扫描 JSON**：大型仓库可能较慢，建议只在确认存在 n8n 工作流时使用。
8. **平台要求**：首次准备需要 Node.js ≥ 24 + npm；osv-scanner 二进制仅支持 Windows amd64
   与 Linux x86_64；cdxgen v13 为 ESM-only，不兼容 Node 20/22。
9. **数据保留**：run 目录只保留最近 5 次；旧 run 的 dossier 被清理后接口返回 404，
   需要重新扫描。
10. **不自动处置**：dossier 与评分只用于人工评估与后续红队验证，不执行任何目标代码或
    自动生成/运行 PoC。

## 11. 验证

```bash
# 架构门禁与 AI-BOM 单测
pytest -q tests/unit/test_aibom_architecture.py tests/unit/test_architecture.py
pytest -q tests/unit/test_aibom_generic_analyzer.py tests/unit/test_aibom_attack_paths.py \
       tests/unit/test_aibom_fusion.py tests/unit/test_aibom_service.py \
       tests/unit/test_aibom_api.py tests/unit/test_aibom_offline_db_and_pipeline.py

# 全量回归（--basetemp 放仓库外，避免系统临时目录 marker 污染）
pytest -q --basetemp J:/ad-pytest-tmp

# 前端类型检查与构建
cd frontend && npm run build
```

真实链路验收：

1. `POST /api/v1/aibom/setup` 安装 cdxgen 13.11.0（Node ≥ 24）、osv-scanner v2.8.0、
   agentic-radar 0.14.2；
2. 扫描 `tests/fixtures/aibom/demo-langgraph-agent`，确认 `risk_topology.json` 与
   `redteam_dossier.json` 生成；
3. 核对 `execute_shell`（C，第 23 行）、`read_workspace_file`（H，第 29 行）、MCP
   `filesystem` 的 `stdio`/`/workspace`、`minimist` 的 `mcp_runtime` 路径与修复版本
   `1.2.6`、`jquery` 的 `separate_boundary` 与 KEV 统计；
4. 在失效代理或 WSL `unshare -n` 下复跑，确认扫描过程不联网、不安装目标依赖；
5. 浏览器验证默认危险路径页签、点击路径高亮/流动动画、节点联动、漏洞外链、Prompt/MCP
   页签与导出 JSON。
