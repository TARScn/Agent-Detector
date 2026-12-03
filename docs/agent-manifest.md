# Agent Manifest 与原子 Tool Registry

> 状态：已落地。代码入口 `domains/discovery/manifest/` 与
> `domains/discovery/tools/`；数据入口 `domains/discovery/data/manifests/`。
> 状态裁决仍归 `EvidenceLedger` / `StateResolver`，Manifest 只产出事实。

## 1. 一个 Agent = 一份 Manifest

`data/manifests/<product>.yaml` 是该产品**全部静态/被动取证知识**的唯一来源：

```yaml
kind: agent_manifest
id: claude_code          # 规范产品 id（矩阵/API/知识关联使用）
asset_key: claude-code   # 资产 id / 实体键 / 归因使用的稳定键（迁移产品保留旧规则 id）
name: Claude Code
vendor: Anthropic
asset_type: AGENT_CLIENT
revision: 3
aliases: [claude, claude-code]
capabilities: {discovery: P0, monitor: P0, protect: P0}
hook_adapter: claude_code
identity_scope: user_home

identity_steps: [...]    # 安装/配置/运行证据
version_steps: [...]     # 自上而下，首个命中即停
enrichers: [...]         # LLM / MCP / Hook 巡检
container: {...}         # Docker 布局（可选）
confidence: {base: 0.5, installed: 0.2, configured: 0.2, running: 0.25, cap: 0.95}
```

**`asset_key` 是身份契约**：已有 `claude-code--<hash>` / `codex-cli--<hash>`
资产与实体键不能因迁移漂移，因此迁移产品显式写旧规则 id；新产品的
`asset_key` 可省略（默认等于 `id`）。`detection_key = asset_key or id`。

## 2. 阶段与门控

| 阶段 | 执行规则 |
| --- | --- |
| `identity_steps` | 按顺序执行；`provides` 声明本步骤证明的谓词（installed/configured/running） |
| `version_steps` | 仅当 identity 阶段尚未得到版本时执行；首个产生版本的步骤即停 |
| `enrichers` | `when` 门控：`always` / `any_present` / `installed` / `running` |

`cli_version_probe` 在加载期强制 `when: installed`：只有被动证据已确认
该二进制属于本产品时才允许执行规则写死的 argv（无 shell、500–15000ms
硬超时、只取首个正则匹配）。

无任何 state 时不造资产（卸载残留配置仍可通过 `when: always` 的 MCP
enricher 产出 refs，但不会凭空建产品资产）。

## 3. 原子工具（10 个）

| 工具 | 职责 | 关键 artifacts |
| --- | --- | --- |
| `fs_stat` | 文件/目录存在性（可选 file/dir 过滤） | `paths` |
| `json_keys_probe` | JSON 顶层键名匹配，永不读值 | `paths`, `matched_keys` |
| `npm_package` | 在共享 npm 根中定位包并读 version | `version`, `package_path` |
| `semver_dir_version` | 版本目录中取最大语义化版本 | `version`, `entry_path` |
| `cli_version_probe` | 对已确认安装的二进制执行固定 argv | `version` |
| `process_match` | 可执行名/命令行 token/exclude 正则；跳过容器进程 | `running_pids`, `executable` |
| `docker_layout` | 容器内 python/npm 布局、状态目录、top 进程、compose 归并 | `detected_assets`, `containers` |
| `structured_llm_extract` | 从 JSON/JSONC/TOML 按路径提取 model/base_url（`{ref}`、`*`） | `llm_endpoints` |
| `structured_mcp_extract` | 按 `key_chain`（支持 `*`）提取 MCP 声明 | `mcp_refs`, `stdio_hints`, `diagnostics` |
| `hook_config_inspect` | 通过 `HookInspectionPort` 只读巡检 Hook 配置 | `hook_state`, `hook_notes` |

所有工具共享一轮 `ToolRuntime`：进程/端口快照只采一次，文件 stat 与
JSON/JSONC/TOML 解析按路径缓存，同一个 JSON 配置 `json_keys_probe` 与
`structured_mcp_extract` 共用一次磁盘读取。隐私边界：宿主侧按文件名/
敏感目录段拒绝 `.env`、私钥、credentials；容器侧沿用严格的
allowlist/denylist；URL 统一剥离 query/fragment/userinfo；stdio 启动线索
只存在于内存 `StdioLaunchHint`，随扫描结束销毁。

## 4. MCP 配置的归属

- **用户级**：写在产品 Manifest 的 `structured_mcp_extract` 步骤里。
- **项目级**：`data/mcp_workspace_sources.yaml` + `WorkspaceMcpProvider`
  统一扫描 `.mcp.json`、`.cursor/mcp.json`、`.vscode/mcp.json`、
  `opencode.json(c)`。
- 一个文件只有一个所有者，避免同一 server 被重复建 ref。

`projects.*.mcpServers`（Claude local scope）用
`entries: [{key_chain: [projects, "*", mcpServers], scope: project,
virtual_path: "{path}::projects:{key}"}]` 表达。

## 5. 新增一个产品

1. 在 `data/manifests/` 新建一份 YAML（`kind: agent_manifest`）。
2. 只引用上表中的工具；参数由工具的 Pydantic strict schema 校验。
3. 写一个 `tests/unit/test_<product>_detector.py` fixture：构造 home 布局
   与 `HostFacts`，用 `manifest_support.ManifestDetector` 断言状态/版本/PID。
4. `python -m pytest -q tests/unit/test_manifest_loader.py` 验证加载期校验；
   全量 `pytest` 必须保持绿。

不需要修改任何 Python 编排代码。

## 6. 验证与调试

```bash
python -m pytest -q tests/unit/test_manifest_loader.py \
       tests/unit/test_discovery_tools.py tests/unit/test_manifest_provider.py
python -m pytest -q
python scripts/mcp-verify/run_verify.py --report mcp-verify-report.md
agent-detector scan
```

设置页「检测规则」暴露已加载 Manifest 的 id/asset_key/revision/步骤数，
以及加载错误；坏文件被隔离，不会拖垮扫描。