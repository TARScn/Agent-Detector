# 资产状态分类与筛选交互（当前实现）

> 适用范围：资产列表页、资产详情顶栏、`GET /api/v1/agents`、`overview` 计数。
> 唯一前端词表：`frontend/src/lib/format.ts`；唯一后端派生层：`application/queries/agent_display.py`、`application/queries/protection.py`。

## 1. 设计原则

1. **一维一问**：运行状态只回答“它是否在运行”；防护状态只回答“它是否可能拦住执行”。部署形态、Hook 子状态、新鲜度不进入主徽章。
2. **筛选项 = 徽章文案**：列表徽章、详情主徽章、筛选下拉/分段按钮逐字一致。
3. **主徽章零括号**：`运行中 / 未运行 / 已移除`、`已防护 / 已接入 / 未防护 / 仅监测`，不得出现 `已挂载（未触发）` 这类复合词。
4. **正常态静默**：数据新鲜度只在异常时以副标/提示条出现；防护的“无法确认”不再作为状态。

## 2. 运行状态（2 档主状态 + 已移除）

| UI 文本 | 胶囊配色 | 后端状态 | 说明 |
| --- | --- | --- | --- |
| **运行中** | 绿色 `success` | `run_state=RUNNING`（`agent_status=RUNNING`） | 本轮观察到运行实例 |
| **未运行** | 中性灰 `neutral` | `run_state=STOPPED`（`CONFIGURED` / `INSTALLED` / `UNKNOWN` / `null`） | 统一灰色；不再在列表区分“已就绪/本地有配置/编排已停/仅安装” |
| **已移除** | 琥珀 `warning` | `run_state=REMOVED`（`presence=ABSENT`） | 不进入“当前资产”主筛选；只在 `需关注`/`已归档` Tab 展示 |

- **部署形态**（CLI 配置 / Compose 编排 / 源码 / 仅安装）只出现在详情页的“部署形态”字段。
- **残留配置副标**：当 `status_basis.installed=false 且 configured=true` 时，`未运行` 胶囊下方显示淡灰小字 `仅存残留配置`；普通静止资产不加副标。
- **交互**：`全部 N | 运行中 N | 未运行 N` 分段按钮，点击即筛选；计数来自 `GET /api/v1/agents` 的 `run_counts`，随当前 Tab、搜索词、防护筛选联动，切换后回到第 1 页。

## 3. 防护状态（4 档主状态）

Hook 支持能力由 `domains/interception/hooks/registry.py::get_adapter(agent_type)` 判定。

| UI 文本 | 胶囊配色 | 后端状态 | 判定 |
| --- | --- | --- | --- |
| **已防护** | 绿色 `success` | `protection_display=PROTECTED` | `hook_state=ENFORCEMENT_VERIFIED` |
| **已接入** | 蓝色 `info` | `protection_display=CONFIGURED` | 支持 Hook 且 `hook_state=CONFIGURED / HOOK_OBSERVED`；具体“未触发 / 仅见放行”放 Tooltip |
| **未防护** | 红色 `danger` | `protection_display=UNPROTECTED` | 支持 Hook 但 `NOT_CONFIGURED`，或 `PARTIAL` / `CONFLICT`，或 Hook 状态不可得 |
| **仅监测** | 中性灰 `neutral` | `protection_display=MONITOR_ONLY` | 无原生 Hook 适配器：平台类（Dify/n8n）、自建应用（LangGraph）、暂未适配客户端（Antigravity/OpenClaw 等） |

- **配置异常副标**：`protection_substate IN (PARTIAL, CONFLICT)` 时，红色 `未防护` 胶囊下方显示淡灰小字 `配置异常`，并自动进入 `需关注` Tab（`attention_reasons` 含 `hook_attach_fault`）。
- **删除项**：`挂载异常`、`无法确认`。数据不可信统一由“仅看数据过期或扫不全”勾选框与新鲜度提示条表达。
- **交互**：`全部 / 已防护 / 已接入 / 未防护 / 仅监测` 下拉，参数 `protection_status=protected|configured|unprotected|monitor_only`。

## 4. 后端契约

### 4.1 `GET /api/v1/agents` 新参数

| 参数 | 取值 | 说明 |
| --- | --- | --- |
| `run_status` | `running / stopped / removed` | 运行状态精确过滤；`removed` 仅供内部/未来使用 |
| `protection_status` | `protected / configured / unprotected / monitor_only` | 防护状态四档筛选 |
| `bucket` | `current / attention / archived` | 互斥清单分桶（旧 `lifecycle` 参数仍保留） |
| `freshness_not_verified` | bool | 过滤非 `VERIFIED` |

响应 `items[]` 新增/更新字段：

```json
{
  "run_state": "RUNNING | STOPPED | REMOVED",
  "residual_config": false,
  "protection_display": "PROTECTED | CONFIGURED | UNPROTECTED | MONITOR_ONLY",
  "protection_substate": "ENFORCEMENT_VERIFIED | CONFIGURED | HOOK_OBSERVED | PARTIAL | CONFLICT | NOT_CONFIGURED | UNKNOWN | UNSUPPORTED",
  "freshness_notice": {"code": "...", "age_seconds": 123, "reason_code": "..."},
  "attention_reasons": ["watch", "evidence_conflict", "identity_conflict", "hook_attach_fault"],
  "bucket": "current | attention | archived"
}
```

响应顶层新增 `run_counts: {all, running, stopped, removed}`（在应用其他筛选后、应用 `run_status` 前计算，供分段按钮计数）。

`GET /api/v1/overview` 的 `agents` 新增 `protection_display_counts: {PROTECTED, CONFIGURED, UNPROTECTED, MONITOR_ONLY}`；`protection_summary` 保留兼容。

## 5. 验收

1. 分段按钮与防护下拉的文案和列表徽章逐字一致，主徽章无括号。
2. 静止 CLI/Compose/自建资产显示灰色“未运行”；LangGraph/Antigravity/Dify 显示灰色“仅监测”；已接入未触发显示蓝色“已接入”；PARTIAL/CONFLICT 显示红色“未防护”+“配置异常”并进入“需关注”。
3. 分段按钮计数随 Tab/搜索/防护筛选更新；筛选变化回到第 1 页，URL 参数可回放。
4. `pytest`、`npm run build`、`tsc` 全绿；变更先留本地，不 push。
