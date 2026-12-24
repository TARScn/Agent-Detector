# 检测规则：Agent Manifest 与框架规则

产品检测知识全部是声明式 YAML，分两类：

| 类型 | `kind` | 目录 | 适用 |
| --- | --- | --- | --- |
| Agent Manifest | `agent_manifest` | `src/agent_detector/domains/discovery/data/manifests/*.yaml` | 有名称的 Agent / 平台产品（一个产品一份） |
| 框架规则 | `framework_rule` | `src/agent_detector/domains/discovery/data/fingerprints/*.yaml` | 自建 Agent 框架（依赖元数据识别） |

Manifest 的完整字段、阶段门控与 10 个原子工具见
[agent-manifest.md](agent-manifest.md)。本文说明两类规则的加载、身份契约与新增流程。

## 1. Agent Manifest（命名产品）

- 加载器：`domains/discovery/manifest/loader.py`；运行时：`manifest/runner.py` +
  `domains/discovery/tools/`（原子工具注册表）。
- 读取顺序（后者按 `id` 覆盖前者）：
  1. 包内 `data/manifests/*.yaml`
  2. 环境变量 `AGENT_DETECTOR_MANIFESTS_DIR` 指向的外部目录
  3. `load_manifests(extra_dir=...)` 显式传入的目录
- 加载期严格校验：`extra="forbid"`；每个步骤的工具名必须在注册表中存在且参数通过 Pydantic
  schema；`cli_version_probe` 强制 `when: installed`；同一 `detection_key` 不能重复。
  解析失败或校验不通过的文件被跳过并记录错误，不影响其他规则与扫描。
- **身份契约**：`detection_key = asset_key or id`。迁移产品在 Manifest 中显式保留旧规则 id
  作为 `asset_key`（如 `claude-code`、`codex-cli`），避免资产 id / 实体键 / 归因历史漂移；
  新产品的 `asset_key` 可省略（默认等于 `id`）。
- 当前内置 16 份 Manifest：Claude Code、Codex CLI、Cursor CLI、GitHub Copilot CLI、Cline CLI、
  Kiro CLI、OpenCode、Claude Desktop、VS Code、Windsurf、Google Antigravity CLI、Hermes、
  ZCode、OpenClaw、Dify、n8n。能力矩阵写在 `capabilities`（discovery / monitor / protect），
  `hook_adapter` 声明可用的 Hook 适配器。
- 新增/调整产品：只改 `data/manifests/<product>.yaml`，并补一个 fixture 测试
  （见 [agent-manifest.md](agent-manifest.md) §5），不需要修改编排代码。

### 旧规则类型已退役

- `client_rule` 已移除（2026-12 重构）。加载器遇到 `kind: client_rule` 会在
  `LoadedRules.errors` 中明确报错 `client_rule is no longer supported; use an Agent Manifest`，
  不会静默忽略外部覆盖目录中的旧规则。原 `client_rule` 的 `container:` 段迁入 Manifest 的
  `container` 字段（`ContainerSpec`）。
- 原 `signature_set`（通用命令行正则初筛）更早已整通道删除：它拿不到版本，且会在参数/路径/
  进程标题上误报。产品发现一律走专属 Manifest 或 `framework_rule`。

## 2. 框架规则（`framework_rule`）

加载器：`domains/discovery/fingerprints/loader.py`；读取顺序同上，外部目录为
`AGENT_DETECTOR_RULES_DIR`。完整示例见 `data/fingerprints/framework_langchain.yaml` 与
`framework_langflow.yaml`：

```yaml
kind: framework_rule
id: langchain
name: LangChain
runtimes: [python, node]
dependencies:
  any:            # 任一命中即可（PEP 503 归一化 / npm scoped 包名）
    - langchain
    - langchain-core
    - '@langchain/core'
```

匹配语义：

- 对"进程 → 项目解析 → 依赖元数据"得到的组件清单做包名匹配
  （dist-info METADATA / lock / pyproject 依赖声明），不做进程名正则。
- `runtimes` 是硬过滤：项目 runtime 不在规则声明内则不匹配（Docker 通道给 npm 包根造的是
  node 项目，python-only 规则不再误配；runtime 未知（如已停止容器）对所有规则保持兼容）。
- 证据分级：组件仅来自声明类出处（`declared`/`locked`，未经 dist-info 确认）时框架资产状态为
  CONFIGURED 而非 INSTALLED——"声明过"不等于"装上了"；任一组件有已安装元数据才回 INSTALLED。
  依赖命中只证明框架**环境**；RUNNING 由进程-项目关联单独给出（多框架诚实规则：RUNNING
  只归应用资产）。
- 内置框架规则：LangChain、LangGraph、CrewAI、AutoGen、Langflow。

## 3. 跨来源归并

`domains/discovery/stages.py::correlate_assets`：HTTP 主动探测按 `listen-port:{port}` 建资产，
Docker 通道按 `compose:` / `container:` 建——同一部署两者 asset_id 必然不同。同主机、规范化
产品名相同（`Dify`/`dify` 同键）时，探测资产折叠进基础设施资产（证据与端口并入）；
无对应方的探测资产保留独立行。

## 4. 验证修改

```bash
python -m pytest -q tests/unit/test_manifest_loader.py \
       tests/unit/test_discovery_tools.py tests/unit/test_manifest_provider.py
python -m pytest -q
agent-detector scan --json
```

设置页「检测规则」展示已加载 Manifest 的 `id/asset_key/revision`、步骤数与加载错误；
坏文件被隔离，不会拖垮扫描。完整 pytest 套件会真实解析打包规则并由检测测试消费。
