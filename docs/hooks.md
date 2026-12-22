# 执行前拦截：Hook 适配与 hook_bridge

只有接入原生 Hook 的 Agent 才能在工具调用**执行前**被阻断。本文说明适配层结构、各平台响应格式、
安装/卸载语义、桥接运行时与故障处置。

## 链路

```
Agent 决定调用工具
   → 执行 Hook 配置里的命令：
       "<python>" -S "<hook_bridge/entry.py>" --agent <type>
         --runtime-file "<hook-runtime.json>" --timeout <http_timeout>
   → hook_bridge 读取 stdin 的 JSON，读取 runtime 描述符与 Token，
     POST 到 /internal/v1/hooks/decide（loopback + Token）
   → hooks/normalizer 规范化成 ToolCall（平台差异至此为止）
   → policy/engine 判定 allow / ask / deny / audit
   → 记录 native_hook 行为事件、更新会话、必要时生成告警
   → interception/hooks 转换成该 Agent 的原生响应（JSON 或退出码），由 hook_bridge 输出
```

`hook_bridge` 只依赖标准库：它位于 Agent 的工具调用路径内，任何导入都是用户能感知的延迟。
安装命令使用 `python -S` 跳过 `site-packages` 扫描，`entry.py` 自行把包根加入 `sys.path`。

## 适配器

`domains/interception/hooks/registry.py` 注册了 7 个适配器：

| Agent | 配置文件 | 写入方式 | 事件 | 响应契约 | Schema 状态 |
| --- | --- | --- | --- | --- | --- |
| Claude Code (`claude_code`) | `~/.claude/settings.json` | `merge` | `PreToolUse`、`PostToolUse`、`SessionStart`、`SessionEnd`（安装器接入前两个） | `hookSpecificOutput.permissionDecision` = allow/ask/deny | 已按官方 hooks 参考核对 |
| Codex CLI (`codex_cli`) | `~/.codex/hooks.json` | `merge` | `PreToolUse` | allow = 空 stdout + exit 0；deny = `{decision:"block", reason}`；ask 按 deny 处理 | 已按 0.167.0 实测 |
| GitHub Copilot CLI (`copilot_cli`) | `~/.copilot/hooks/agent-detector.json`（或 `COPILOT_HOME`） | `dropin` | `preToolUse`、`postToolUse` | allow/audit 空 stdout；deny/ask 顶层 `permissionDecision` | 已按 1.0.119 实测 |
| OpenCode (`opencode`) | `~/.config/opencode/plugins/agent-detector.js`（或 `OPENCODE_CONFIG_DIR` / `XDG_CONFIG_HOME`） | `plugin` | `tool.execute.before`、`tool.execute.after` | `Plugin.define` + `ctx.tool.hook`；allow 静默，deny/ask 抛错；after 只上报不阻断 | 已按 2.4.4 实测 |
| Cline CLI (`cline`) | `~/.cline/hooks/`（或 `CLINE_DIR` / `CLINE_CONFIG_DIR`） | `script` | `PreToolUse`、`PostToolUse` | `{cancel: true, errorMessage}` 阻断并中止整轮；ask 按 cancel fail-safe | 已按 3.0.76 实测 |
| Cursor (`cursor`) | `~/.cursor/hooks.json` | `merge` | `beforeShellExecution`、`beforeMCPExecution` | `{permission, user_message, agent_message}` + `failClosed` | **待验证**：首期只接两个检查点 |
| Kiro CLI (`kiro_cli`) | `~/.kiro/hooks/agent-detector.json` | `dropin_list` | `PreToolUse`、`PostToolUse` | exit 2 + stderr 阻断，exit 0 放行；ask 按 exit 2 | **待验证**：按 Kiro v1 文档实现 |

写入方式：

- `merge`：编辑共享 JSON 文件，只替换/删除带 `__agentDetector` 标记的条目。
- `dropin`：拥有一个独立文件（如 `~/.copilot/hooks/agent-detector.json`），不碰用户其他 Hook 文件。
- `dropin_list`：独立文件，`hooks` 键是带 `trigger` 的条目列表（Kiro v1）。
- `plugin`：生成一个带标记的插件模块（OpenCode）。
- `script`：在 hooks 目录下按事件名生成可执行脚本（Cline）。

`config_digest` 只对 Hook 配置段做哈希（插件/脚本按生成内容），修改 env/model 等无关设置不会
重置已实证的保护状态；修改 Hook 配置才会开启新的观测窗口。

"待验证"会一路显示到界面：设置页与 `agent-detector hooks status` 都会标注，不会把未核对的
适配说成已支持。

各平台的原始载荷示例（Claude）：

```json
{
  "session_id": "session-1001",
  "hook_event_name": "PreToolUse",
  "cwd": "D:\\Project-A",
  "tool_name": "Bash",
  "tool_input": { "command": "Remove-Item -Recurse -Force D:\\ImportantData" }
}
```

本工具返回：

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "[Agent Detector] 命中受保护路径删除策略"
  }
}
```

## 安装与卸载

```bash
agent-detector hooks status                  # 每个 Agent 的配置状态
agent-detector hooks plan claude_code        # dry-run：打印将要写入的内容
agent-detector hooks install claude_code --apply
agent-detector hooks uninstall claude_code --apply
agent-detector hooks snippet cursor          # 手工粘贴用片段
agent-detector hooks doctor [agent]          # 用已安装的 Hook 真实探测一次决策服务
```

对应 API：

```
GET  /api/v1/hooks
POST /api/v1/hooks/{agent_type}/plan|install|uninstall
GET  /api/v1/hooks/{agent_type}/snippet
POST /api/v1/hooks/{agent_type}/doctor
```

安装器遵守三条规则：

1. **绝不覆盖用户配置**：只增删带标记（`__agentDetector`）或可识别为 `hook_bridge` 的条目，
   其他 Hook、权限与无关键原样保留。
2. **未确认不写文件**：`apply=False`（CLI 默认、API 默认）只返回"将会写入什么"。
3. **写前备份**：首次修改前生成 `settings.json.agent-detector.<ts>.bak`；写入使用临时文件 + 原子替换。

状态机（安装检查）：`INSTALLED`（事件齐全）/ `PARTIAL`（只接了部分事件，界面显示保护降级）/
`NOT_INSTALLED` / `CONFLICT`（配置不是合法 JSON、脚本冲突或含非本工具写入的条目）。

`install --apply` 成功后会自动执行一次 `doctor`：用安装的 argv 向决策服务发一条只读工具调用，
验证拿到的是真实的 allow/audit 判定，而不是 bridge 的 fail-closed 兜底。

## 桥接运行时（runtime / token / timeout）

`agent-detector serve` 启动时调用 `ensure_runtime_state()`：

- 生成或读取 Token，写入私有文件（默认 `<data>/hook.token`；`AGENT_DETECTOR_HOOK_TOKEN` 可显式指定）；
- 写入 `hook-runtime.json`（`url` / `token_file` / `pid` / `started_at` / `host` / `port`），
  内容不含 Token 本身，路径可用 `AGENT_DETECTOR_HOOK_RUNTIME_FILE` 调整；
- 安装到 Agent 配置里的命令只引用 runtime 文件绝对路径，因此服务改端口不需要重装 Hook。

`hook_bridge` 在使用前校验 runtime 与 Token 文件：

- POSIX 下要求文件属主为当前用户且权限为 `0600`；
- URL 必须是 `http(s)` 回环地址（`localhost` / `127.0.0.0/8` / `::1`），否则拒绝；
- Token 读取顺序：`--token` → `AGENT_DETECTOR_HOOK_TOKEN` → runtime 的 `token_file`。

超时分层：安装时写入 Agent 配置的外层超时默认 15 秒（`AGENT_DETECTOR_HOOK_TIMEOUT`）；
bridge 的 HTTP 超时取 `min(8, 外层 - 0.5)` 秒（`AGENT_DETECTOR_HOOK_HTTP_TIMEOUT` 可调上限），
确保决策服务异常时 bridge 能在 Agent 自身超时之前按失败模式给出响应。

## 故障处置（fail-closed / 审计放行）

| 场景 | 行为 |
| --- | --- |
| 决策服务不可达、超时、返回非 JSON | 按 `AGENT_DETECTOR_HOOK_FAILURE_MODE`：`block`（默认）拒绝调用；`allow` 放行并在消息中说明 |
| runtime/Token 文件缺失、权限过宽或 URL 非回环 | bridge 直接按失败模式处置，不发起请求 |
| 策略规则里引擎异常 | 同上，`PolicyEngine.decide_error` 生成对应结论 |
| 载荷不是合法 JSON | 视为故障，按同样规则处置（不会静默放行） |
| Hook 配置被移除 | `inspect` 检测到，Agent 保护状态变为"未安装/降级"，界面与 CLI 都会显示 |

各适配器的失败响应：

- Claude Code：`hookSpecificOutput.permissionDecision` = deny / allow。
- Codex CLI：失败阻断时 `{decision:"block", reason}`；审计放行时输出空 stdout。
- Copilot CLI：失败阻断时顶层 `{permissionDecision:"deny", permissionDecisionReason}`；放行时空 stdout。
- Cline：失败阻断时 `{cancel: true, errorMessage}`；放行时 `{cancel: false}`。
- Cursor：`{permission:"deny"/"allow", user_message, agent_message}`。
- Kiro CLI：进程退出码契约——失败阻断 exit 2，放行 exit 0。
- OpenCode：由生成的插件直接调用决策接口，失败按插件内 fail-closed 逻辑抛错。

`decision=allow` 不等于执行成功：成功与否由 `PostToolUse` 事件确认，写入 `execution_status`
（`allowed` / `blocked_by_hook` / `succeeded` / `failed`）。设计文档 §7 明确要求不要把两者混为一谈。

## 决策接口

```
POST /internal/v1/hooks/decide
Header: X-Agent-Detector-Token: <data/hook.token 的内容>
Body:   {"agent_type": "claude_code", "payload": {…平台原始载荷…}, "bridge_pid": 1234}
```

- 只监听 loopback；Token 首次使用时生成到 `data/hook.token`（POSIX 下 chmod 600）。
- 正式桌面产品应换成带用户 SID 访问控制的 Named Pipe，见设计文档 §8 与"待开发"清单。
- `bridge_pid` 是桥进程的父 PID：服务用它沿父进程链找到 Agent 运行实例，作为归属的直接证据。
- 响应包含 `decision/risk_level/reason/matched_rules/policy_id/event_id/latency_ms`，以及
  `exit_code/stderr`（供 Kiro 这类退出码契约使用）与平台原生 `response`。

## 性能

一次判定包含：规范化 → 规则匹配（内存中，正则预编译）→ 一次 SQLite 写入。响应里带 `latency_ms`，
事件表也记录了耗时来源。`python -S` 与 runtime 描述符避免了启动时的 site-packages 扫描与
cwd 相关路径查找；`hooks doctor` 会输出一次真实往返的 `latency_ms`。
