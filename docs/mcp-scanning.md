# MCP 扫描与协议探测

本文说明 Agent Detector 的 MCP 证据链：配置声明 → stdio 进程关联 → 协议探测 → 工具能力/投毒快照。实现入口：

- `src/agent_detector/domains/discovery/sources/mcp.py`：多客户端配置发现、URL 脱敏、stdio 启动参数的内存读取。
- `src/agent_detector/domains/discovery/sources/mcp_process.py`：stdio 启动器/子进程关联。
- `src/agent_detector/domains/discovery/probes/mcp_protocol.py`：受控 JSON-RPC 探测。
- `src/agent_detector/application/workflows/scan/evidence.py`：证据落库、关系确认、投毒/漂移告警。
- `GET /api/v1/agents/{entity_id}/mcp`：控制台读取视图。

## 协议矩阵

| 协议版本 | 握手 | 后续请求 | 备注 |
| --- | --- | --- | --- |
| `2026-07-28` | `server/discover`（discover-first，可选） | 每个请求带 `_meta`：`io.modelcontextprotocol/protocolVersion`、`clientInfo`、`clientCapabilities`；HTTP 头 `MCP-Protocol-Version`、`Mcp-Method` | 无状态；不发 `initialize`/`notifications/initialized`；无 session/GET 流 |
| `2025-11-25` / `2025-06-18` | `initialize` → `notifications/initialized` | 后续请求带 `MCP-Protocol-Version`（`2025-06-18+`）与 `Mcp-Session-Id`（如服务端下发） | cursor 分页 |
| `2024-11-05` | `initialize` → `notifications/initialized` | 不带版本头 | HTTP+SSE 旧通道 |

探测顺序为 **discover-first**：先发 `server/discover`；成功则读 `supportedVersions` 和 `_meta["io.modelcontextprotocol/serverInfo"]`，选现代版本走无状态路径；只支持旧版则回退 `initialize`；`-32022` 按返回版本重试；`-32601`/404/405/非 JSON 回退旧版；声明为 SSE 或 POST 404/405 非 JSON 时回退 SSE GET。旧版与 SSE 路径保持原有行为。

## 安全与隐私边界

- 默认只探测回环地址（`127.0.0.1`/`::1`/`localhost`）；远端需要显式设置 `AGENT_DETECTOR_MCP_PROBE_ALLOW_REMOTE=1`，否则落 `skipped`。
- `follow_redirects=False`、`trust_env=False`、串行请求、单请求超时；响应体按 256KB 上限流式截断。
- 只发 `server/discover`、`initialize`、`notifications/initialized`、`tools/list`；**永不发** `tools/call`、`resources/read`、`prompts/get`。
- 配置 URL 去掉 query、fragment 与 userinfo；stdio 的 command/args/env 只在内存中读取用于匹配，不落盘、不返回 API。工具描述原文不落盘；只落单向哈希与非敏感投毒计数。
- 探针/进程关联只写 `mcp_config_refs` / `mcp_tool_snapshots` / `security_alerts`，不改写 `agent_status` 或 lifecycle；`not_running` 仅信息态。

## 状态语义

`run_status`（stdio）：

| 值 | 含义 |
| --- | --- |
| `correlated` | 找到唯一匹配进程，且祖先进程链到达 Agent 客户端 |
| `running_unlinked` | 找到匹配进程，但没有 Agent 祖先（或仅有 docker 启动器） |
| `ambiguous` | 多个同分候选，无法安全归属 |
| `not_running` | 当前快照没有匹配进程；不触发移除判定 |

`probe_status`（http/sse）：

| 值 | 含义 |
| --- | --- |
| `verified` | 完成协商并成功 `tools/list` |
| `unauthorized` | HTTP 401/403 |
| `not_mcp` | 端点响应但不是 JSON-RPC MCP |
| `timeout` / `error` | 超时 / 连接或协议错误 |
| `skipped` | 策略上未探测（远端未开启、超出预算）；coverage 记为 `NOT_RUN`，不是失败 |
| `unknown` | 尚无线索 |

## 工具投毒与 Rug-Pull

- `analyze_description()` 保留展示用清洗文本，同时返回 `hidden_chars` 计数与 `injection_indicators` 类别计数。
- `desc_hash` 对**原始描述**做规范化哈希，`schema_hash` 对 inputSchema 哈希；`mcp_tool_snapshots.hash_version` 区分旧的清洗文本哈希（1）与新的原始哈希（2），升级后首轮只回填不告警。
- 新工具命中投毒 → `mcp_tool_poisoning` 告警（隐藏字符+注入同时命中为 `critical`，否则 `high`）；已有工具描述变化且 `hash_version>=2` → `mcp_tool_drift` 告警（schema 未变 `high`，schema 也变 `medium`）。
- 告警使用稳定 `dedupe_key`（kind + server + tool + desc_hash），同一发现连续扫描只保留一条；`detail` 不含原始描述。

## 配置源

用户级配置由各产品的 Agent Manifest（`domains/discovery/data/manifests/*.yaml` 的
`structured_mcp_extract` 步骤）声明；项目级公共文件由
`domains/discovery/data/mcp_workspace_sources.yaml` + `WorkspaceMcpProvider` 统一扫描。
一个配置文件只有一个所有者，避免同一 server 被两处重复建 ref。

| 客户端 | 路径 / 键 |
| --- | --- |
| Claude Code | `~/.claude.json` 顶层 `mcpServers`、`projects.<root>.mcpServers`（Manifest）；项目 `.mcp.json`（workspace） |
| Cursor | `~/.cursor/mcp.json`（Manifest）；项目 `.cursor/mcp.json`（workspace） |
| Codex CLI | `~/.codex/config.toml` 的 `[mcp_servers.*]`（Manifest） |
| VS Code | 用户 `settings.json` 的 `mcp.servers`（Manifest）；项目 `.vscode/mcp.json` 的 `servers`（workspace） |
| OpenCode V2 | `~/.config/opencode/opencode.json[c]`（Manifest）；项目 `opencode.json[c]`（workspace）的 `mcp.servers`（兼容旧 `mcp` 直挂） |
| ZCode | `~/.zcode/settings.json` / `~/.zcode/v2/setting.json` 的嵌套 `mcp`（Manifest） |
| Windsurf | `~/.codeium/windsurf/mcp_config.json`（Manifest） |
| Claude Desktop | 三平台 `claude_desktop_config.json`（Manifest） |

stdio 关联不再二次读盘：`structured_mcp_extract` 解析配置时同步产出
内存态 `StdioLaunchHint`，`correlate_stdio_processes` 直接消费它。

## 验证

```bash
pytest tests/unit/test_mcp_runtime.py tests/unit/test_mcp_config_sources.py \
       tests/unit/test_mcp_schema_migration.py tests/unit/test_mcp_coverage.py \
       tests/unit/test_mcp_console_api.py tests/unit/test_probe.py -v
pytest tests/integration/test_mcp_scan_flow.py -v
pytest
```

真实 Agent 对比使用 `scripts/mcp_e2e.py`（默认 dry-run；`--apply` 才临时改配置并自动还原）。
Linux VM 主矩阵（配置发现 + stdio + HTTP 协议 + 投毒）使用 `scripts/mcp-verify/vm_full_verify.py`；
容器端口归因与 Tetragon 使用 `scripts/mcp-verify/linux_verify.py`，说明见 `scripts/mcp-verify/README.md`。
