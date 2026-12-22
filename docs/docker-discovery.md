# Docker 容器 Agent 发现（Docker Core）

通过只读 Docker API 发现本机容器中运行的 Agent：枚举全部容器（含已停止），
筛选候选，读取容器内静态文件与依赖元数据，识别 Agent 框架与版本，连同证据
写入 SQLite。不引入 Docker Events 监听与 eBPF；每次 `agent-detector scan`
做一次全量容器扫描。

> **证据等级声明**：Docker Core 能回答"容器里存在什么框架、什么版本"。依赖
> 命中只证明框架*环境*（INSTALLED）；只有容器处于运行状态且存在进程证据时，
> 资产才会带 RUNNING 状态。静态指纹**不能证明** Agent 正在实际执行任务——
> 运行行为确认依赖后续的 Docker Events / 行为检测迭代。

## 数据链路

```
Docker API（只读：list / inspect / top / get_archive，绝不 docker exec）
    ↓
枚举全部容器（运行中 + 已停止）
    ↓  infra/docker/client.py + session.py   传输层：四个只读调用 + 读门槛（allow/deny）+ 硬看门狗
    ↓  domains/discovery/sources/docker_agents.py   候选筛选（宽松 OR：镜像/命令/进程/运行时）
    ↓
候选容器深扫：
    ├─ 声明依赖   requirements*.txt / pyproject.toml / uv.lock / poetry.lock / package.json
    ├─ 已安装(Python)  site-packages 目录归档流式扫描 *.dist-info/METADATA
    ├─ 已安装(Node)    node_modules/<pkg>/package.json 定向读取
    └─ 容器内 client   由 Manifest 的 container 段驱动（npm 全局包 / 配置 / top 进程）
    ↓
domains/discovery/stages.py detect_frameworks(...)（复用宿主侧同一框架识别与打分）
    ↓
application/workflows/scan（runner / evidence / inventory / projection）
    → entities / observations / claims / entity_snapshots / agent_instances
    ↓
CLI（agent-detector scan / agents list）· Web API（/api/v1/agents）· 控制台徽标
```

## 采集通道

| 模式 | 前提 | 覆盖 | 盲区 |
| --- | --- | --- | --- |
| Docker API（默认） | 本机 daemon 可达（Windows npipe / Linux socket） | 运行中与已停止容器内的 Python/Node 框架环境、OpenClaw 等容器内 client | daemon 不可达时整条通道静默降级（stats 记 `error`）；容器需挂载真实文件系统 |
| `--no-docker` / `{"docker": false}` | —— | 跳过容器通道 | 容器资产失去复核（已有资产保持原状，不做判定） |

## 候选筛选

筛选是**宽松 OR，宁多勿漏**：容器名与镜像名都不可信（`python-app` 完全可能
在跑 LangGraph）。命中任一信号即进入深扫，筛选只影响成本、不做资产结论：

1. 镜像名/标签命中 `docker_hints.yaml` 的 `image_keywords`；
2. 启动命令命中 `command_tokens`；
3. `docker top` 进程命令行命中 `command_tokens`；
4. 镜像仓库末段或进程名暴露 python/node 运行时（`runtime_image_bases` /
   `runtime_process_names`）——运行时容器全量进入依赖扫描。

**筛选分两步走（T3）**：先只用 brief（信号 1/2 + 镜像运行时回退）筛选——
大多数容器在这里就定下候选，重 daemon 的 `docker top` 不必为筛选取证白跑；
brief 未命中的运行中容器才补一次 `top` 查进程 token（信号 3 与进程运行时），
已停止容器从不调 `top`。候选（无论从哪一步进来）再取一次 `top` 供 RUNNING
证据与进程形态的命中理由——同一容器最多调一次 `top`，非候选容器可能零调用。

已停止容器没有进程列表，靠 1/2 与镜像运行时判断；`get_archive` 对停止容器
同样可用，深扫不受影响。

## 识别与版本

- **框架识别**复用宿主侧 `detect_frameworks`：容器视为一个项目边界（类比
  venv），容器内全部进程归属该应用。依赖命中 → INSTALLED；"单一框架才挂
  进程"的诚实规则原样生效——一个容器内多框架并存时谁都不挂 RUNNING。
- **已停止（或拿不到进程列表）的容器永不 RUNNING**（识别后强制剥离，置信度
  相应扣回 `running` 权重）。
- **版本出处链**：已安装包元数据（dist-info METADATA / node_modules
  package.json）> 锁定文件（uv.lock / poetry.lock）> 声明依赖（requirements /
  pyproject / package.json）> 镜像标签（仅单框架且别无版本时，confidence
  0.4）> `UNKNOWN`。任何一级读不到就返回 UNKNOWN，绝不猜测。
- **容器内 client**：v1 覆盖 OpenClaw——npm 全局根（`/usr/local/lib/node_modules`、
  `/usr/lib/node_modules`）的 `openclaw/package.json` 给出 INSTALLED 与版本，
  `/root/.openclaw/openclaw.json` 顶层键（gateway/agents/models）给出
  CONFIGURED，top 进程命令行命中给出 RUNNING。

### 生命周期（与宿主资产同一套账）

- 资产身份：`build_asset_id(hostname, rule_id, "container:<短ID>")`——与宿主
  资产永不冲突；同一框架出现在多个容器时是彼此独立的资产（v1 不做跨容器合并）。
- 实例身份：容器内 PID + 容器 `StartedAt` 锚定——容器重启即新实例；停止容器
  没有 running_pids，自然没有实例行。
- 复核（`_reconfirm_unseen` 容器分支，宿主路径规则不适用；只产出存在性
  observation，判定收敛到 `domains/aggregation/state_rules.py`，写侧由
  `application/workflows/scan/state_resolver.py` 适配）：
  - 容器已删除 → 资产与应用**硬删**；
  - 容器被深扫但框架资产未再现 → 资产**硬删**（依赖已卸载），应用行置
    inactive（无法区分"仅剩 SDK 依赖"与"依赖全清空"，保守处理）；
  - 容器在但不构成候选（如运行时进程已退出）→ 资产与应用置 **inactive**
    （本轮无判定）；
  - Docker 通道故障但枚举成功 → **降级复核（T2）**：被枚举确认仍在的
    容器/compose 项目出 PRESENT + `verification=FAILED` + 中文理由，
    实体落 WATCH（可见、待复核），内部状态绝不伪造；缺席/归档结论本轮
    一律不出；
  - Docker 通道被禁用或枚举本身失败 → 容器资产**不做任何判定**（与
    detector 崩溃同一守卫），绝不因"缺席"误删。
- 库存行带 `origin`（host/docker）与 `container_id`（实体属性与 `agent_instances` 各一份）。

## 安全边界

- **只读 API**：仅 `containers/list`、`containers/{id}/inspect`、`top`、
  `get_archive`（下载方向）。**绝不 docker exec**，被扫描容器无感知。
- **读取允许名单**：只有清单/锁定/包元数据文件名可读（pyproject.toml、
  requirements*.txt、uv.lock、poetry.lock、package.json、package-lock.json、
  `*.dist-info/METADATA`、node_modules 内 package.json、已知 agent 配置文件）。
- **拒绝名单双保险**：含 `.env`、`secret`、`credential`、`passwd`、`shadow`、
  `token`、`id_rsa`、`.pem`、`.key`、`.git/`、`.ssh/` 等片段的路径一律不读、
  连存在性都不探测。宁可误伤（如 tokenizers 包的元数据被挡）也不冒密钥风险。
- **读取封顶**：单文件默认 256KB（`DOCKER_READ_MAX_BYTES`，stat 预检超限
  直接跳过，不发起 GET）；目录归档的解析受字节预算（默认 2GB，
  `DOCKER_ARCHIVE_BYTE_CAP`）约束——解析到预算即收手，其余**排干到 EOF**。
  注意目录的 stat.size 只是 inode 大小（4096），拦不住大树；好在 npipe 上
  归档总流量与预算无关（解析/排干只是同一条流的分拆），预算只决定元数据
  覆盖率，不改变扫描成本。
- **归档流不可半途而废（npipe 实测）**：Windows 命名管道上，提前放弃一个
  正在生成的归档流（读一个块就断开、字节/时间封顶中途退出）会让 daemon 的
  tar 生成协程永久阻塞、按容器楔死整条归档通道（任何客户端、任何新连接都
  挂起，数分钟后才自愈）；`stream.close()` 只是把连接还回池，daemon 根本
  察觉不到。因此存在性/大小探测一律走 `HEAD /archive`（不生成 tar，可放心
  高频使用），GET 只发给 stat 确认过的目标且必须读完。
- **硬看门狗**：npipe 的读超时不可靠（响应头等待可能永不返回）。每个 Docker
  操作因此在独立守护线程里限时执行，超时即抛 `DockerStalled` 放弃该操作；
  单个客户端连续失联 3 次后通道熔断。失联的容器从候选集摘除、整轮通道标记
  failed，缺席/归档类结论本轮一律不出——**绝不把"没扫成"当"已卸载"**。
  在这条红线之上做**逐容器降级复核（T2）**：`containers/list` 是轻调用，
  失联轮通常仍然成功——凡被枚举确认仍在的容器/compose 项目，照常出
  `presence=PRESENT` 正证据，同时带 `verification=FAILED` 与中文理由
  （"容器仍在（本轮枚举确认），深探测失联未复核"），实体落 `WATCH`
  （可见、待复核）。容器内部状态（INSTALLED/RUNNING）绝不凭枚举伪造。
  stats 以 `error`（本轮失联）+ `degraded`（降级容器数）如实记录。
- **最小权限提示**：Docker API 等价于宿主 root。请确保运行扫描器的账号本身
  受控，不要把 docker socket/npipe 暴露给不可信进程；本工具只发起上表四个
  只读调用，但不改变 daemon 的权限面。

## 配置项（环境变量）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `AGENT_DETECTOR_DOCKER_ENABLED` | 1 | 总开关（CLI 另有 `--no-docker`） |
| `AGENT_DETECTOR_DOCKER_TIMEOUT` | 20 | daemon 单次调用硬期限（秒，1–300；读超时不可靠，仅作兜底） |
| `AGENT_DETECTOR_DOCKER_MAX_CONTAINERS` | 200 | 单次扫描容器数上限（≤5000） |
| `AGENT_DETECTOR_DOCKER_READ_MAX_BYTES` | 262144 | 单文件读取上限（字节；stat 预检超限直接跳过） |
| `AGENT_DETECTOR_DOCKER_ARCHIVE_BYTE_CAP` | 2147483648 | 目录归档的解析预算（npipe 上总流量与预算无关，预算只决定"解析到哪、其余排干"） |
| `AGENT_DETECTOR_DOCKER_ARCHIVE_TIME_CAP` | 60 | 目录归档排干的看门狗期限基数（秒） |
| `AGENT_DETECTOR_DOCKER_PROBE_CACHE_TTL` | 86400 | 深探测结果按镜像 digest 缓存的 TTL（秒，0 关闭，上限 7 天）——digest 不变即镜像层内容不变，archive 读取/存在性探测/site-packages 枚举跨扫描复用；身份锚点（容器 ID、PID、StartedAt）永不缓存，每轮活算 |

## 平台产品跨环境识别（container 段通用机制）

Agent Manifest 支持可选的 `container:` 段（`contracts/fingerprints.py` 的 `ContainerSpec`）：声明
容器内 npm 全局根、python 项目根、包目录名、配置文件路径、进程 token 与
镜像关键词。docker 通道按 Manifest 做定向只读探测，**宿主与容器共用同一条产品
规则**——OpenClaw、n8n、Dify 均走此机制（OpenClaw 的容器识别已从硬编码
迁入其 YAML）。

以 n8n 为例的覆盖矩阵：

| n8n 形态 | 通道 | 关键证据 | 版本 |
| --- | --- | --- | --- |
| Docker 容器（任意宿主 OS） | docker 通道 | 镜像词 `n8n` 筛选 → `/usr/local/lib/node_modules/n8n/package.json`、`/home/node/.n8n`、容器内进程名 `n8n` | package.json（实勘 2.44.7） |
| Windows 宿主 npm -g | Agent Manifest 引擎 | `%APPDATA%\npm\node_modules\n8n` + `~/.n8n` + cmdline `node_modules/n8n` | package.json |
| Linux 宿主 npm -g | Agent Manifest 引擎 | `/usr/local/lib/node_modules` 或 `/usr/lib/node_modules` | 同上 |
| macOS / nvm / 自定义 prefix | Agent Manifest 引擎 | npm 根探测兜底 | 同上 |
| n8n Cloud（SaaS） | 不适用 | 本机无资产 | —— |

**多容器部署按 Compose 项目归并（2026-10-29，Dify）**：`container.compose_scope:
true` 声明"一次部署 = 多个容器 = 一个实体"。Dify 的 api / worker /
api_websocket / worker_beat 共用 `dify-api` 镜像（`/app/api` 布局），另有
web / sandbox / plugin-daemon 等周边容器；全部容器带
`com.docker.compose.project` 标签 → 归并为**一行** Dify 资产（scope =
compose 项目名，asset_id 稳定于部署而非容器重建）。成员容器的状态/证据/
PID 取并集，版本取首个已知成员（`/app/api/pyproject.toml` 的
`[project] version`，`python_roots` 机制，实勘 1.18.0），主容器取首个有
安装证据的成员（生命周期复核以它的存续为准）；实例行仍按成员容器逐一
锚定各自的 StartedAt 与 container_id。进程 token 全部用实勘的独有命令行
片段（`app:socketio_app` / `celery_entrypoint` / `dify_agent.server`）——
`celery -A app.celery` 这类通用写法不进 token 表（随机 celery 应用的误报
风险）。无 compose 标签的部署自动退回每容器一资产。

依赖口径并存：产品包根（如 `.../node_modules/n8n`）注册为容器内已知项目根，
对其做**兴趣驱动的定向读**（npm 安装路径即包名，逐个探测
`<root>/node_modules/<名>/package.json`，不需要 readdir，与声明列表无关）。
`framework_langchain.yaml` 的 any 名单含 npm scoped 名 `@langchain/core`，
因此 n8n 容器同时产出 n8n 平台资产（AGENT_PLATFORM）与 LangChain 框架资产
（真实安装版本）。AGENT_PLATFORM 资产经库存第三道门进入 Agent 列表
（签名集里的平台 sighting 同样开始进入列表，无进程后自动 removed）。

**资产清单按实体合并（2026-10-26 用户裁定）**：清单的统计单位是 Agent
实体 —— 容器产品或自建应用一行；依赖的框架**不单独成行**，折叠为实体的
`dependencies`（列表页显示"依赖 LangChain 1.2.8"小字）。包含关系在详情页
由「项目与依赖」的组件表呈现（n8n 的 `@langchain/core` 1.2.8），
2026-10-27 起**不再单独渲染"识别的框架"卡** —— 同一依赖在详情页只出现
一次。自建项目统一用应用名（agentTest_langchain 一行，详情显示识别为
LangChain + LangGraph 及各自版本）。框架行仍在库中独立复核；应用/框架的
合并与展示派生发生在读取模型（`application/queries/agent_query.py` +
`application/queries/agent_display.py`），列表、详情、总览计数
（`/overview`、`/discovery/summary`）与 CLI 共用同一套口径，数字永远一致。

两个工程细节：包根/状态目录的存在性探测探**小文件或目录 tar 首块**，探大
目录会让 daemon 开始生成几百 MB 归档、断流检测滞后拖垮后续请求 —— 归档
调用带一次超时重试兜底；容器内进程被官方镜像改名为产品名（n8n）时，按
「首段可执行名精确相等」匹配 process_tokens。

## 真机验证手册

单元测试全程使用 fake client（内存 tar），不依赖真实 Docker。真机冒烟：

```bash
# 0. 启动 Docker Desktop，确认 daemon 可达
docker ps

# 1. 造四个验证容器
docker run -d --name lg-running python:3.12-slim \
  sh -c "pip install langgraph && sleep infinity"
docker create --name lg-stopped python:3.12-slim \
  sh -c "pip install langchain && exit"          # 只装不跑的停止容器
docker run -d --name web nginx:alpine             # 负样本：AI 无关
# openclaw 容器按你的镜像实际情况准备（node + npm 全局 openclaw）

# 2. 扫描并查看
agent-detector scan --json
agent-detector agents list                        # 容器资产带 container=<短ID>
agent-detector agents show <asset_id>             # 证据含 container_metadata
```

期望：`lg-running` 产出 LangGraph 资产（INSTALLED+RUNNING，实例为容器内
PID）；`lg-stopped` 产出仅 INSTALLED；`web` 不产出任何资产；`stats.docker`
显示 `containers_total=4`（或按实际数量）。

## 已知局限与后续

- 静态指纹不能证明 Agent 正在执行任务（见顶部声明）；行为确认需要
  Docker Events 监听与运行行为检测（后续迭代）。
- 一个 Agent 由多个容器组成时，各容器产出独立资产，不做跨容器合并。
- Agent Manifest 的容器感知限于 `container` 段声明的定向读取范围；容器内
  Claude Code 等 `--version` 探测需要 exec，v1 明确禁用。
- `docker top` 依赖容器内有 ps：alpine/busybox 镜像不支持 `-eo` 自定义格式时
  自动回退 daemon 默认 `-ef`（解析器兼容其列名）；连 ps 都没有的镜像拿不到
  进程列表，按"停止容器"的诚实规则处理（绝不虚标 RUNNING）。
- site-packages 归档枚举在超大镜像下受字节/时间封顶约束，极端情况枚举不全，
  版本降级到声明/镜像标签出处（置信度相应更低）。
- 弱 daemon（如 2 核 VM 上被 tetragon + 十几个容器挤占）会让深探测高频撞
  看门狗。T1 摘要缓存把深探测成本变成一次性：首轮成功探测的结果按镜像
  digest 落库（`docker_probe_cache` 表），次轮起同 digest 容器零归档读；
  部分成功的失联轮按路径粒度增量填充缓存。失联轮由 T2 降级复核兜底，
  dify 这类多容器部署不再从清单消失。
