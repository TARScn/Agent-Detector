# Windows 部署与 Sysmon 采集

首期目标是 Windows 10/11 原生运行的 Agent。本文说明 Windows 侧的通道选择、Sysmon 配置与已知限制。

## 通道选择

`agent-detector channels` 会如实报告本机状态（不会为了"看起来正常"而假装可用）：

| 通道 | Windows 可用性 | 说明 |
| --- | --- | --- |
| Sysmon | 需手动安装并启用通道 | 进程创建 / 网络连接 / 文件创建与删除；Event ID 3 默认关闭 |
| auditd | 不可用 | Linux 专用 |
| Tetragon | 不可用 | Linux eBPF 专用（见 [ebpf-monitoring.md](ebpf-monitoring.md)） |
| 进程采样（poll） | 始终可用 | 无需权限，只有进程执行级信息 |
| 出站连接观察（netmon） | 始终可用 | 只读 socket 表与 DNS 缓存，连接级证据 |
| 原生 Hook | 按 Agent 安装 | 唯一的**执行前拦截**通道 |

`agent-detector collect` 在 Windows 上的默认模式：Sysmon 通道可读时用 `sysmon`，否则自动降级为 `poll`。

## 安装并配置 Sysmon

```powershell
# 1. 下载并安装（管理员权限；本工具不做这一步）
#    https://learn.microsoft.com/sysinternals/downloads/sysmon
#    或 winget install Microsoft.Sysinternals.Sysmon --source winget
sysmon64.exe -accepteula -i

# 2. 合并采集配置：先导出你现有的配置，再把 configs\sysmon.xml 的开关并进去
sysmon64.exe -c            # 打印当前配置
sysmon64.exe -c configs\sysmon.xml

# 3. 设置通道体积上限（必做）：
#    通道若处于保留/自动备份模式（retention/autoBackup），日志写满后会
#    持续生成归档 .evtx 文件，可撑爆系统盘。设为循环覆盖并封顶：
#    /rt:false 到上限后覆盖最老记录，/ab:false 不写归档，/ms 为字节上限。
wevtutil sl Microsoft-Windows-Sysmon/Operational /rt:false /ab:false /ms:524288000

#    核对结果（应看到 logMode: Circular、maxLogSize: 524288000）：
wevtutil gl Microsoft-Windows-Sysmon/Operational

# 4. （控制台非管理员运行时）授予当前用户通道读权限
#    通道默认仅管理员可读；/ca 必须传完整 SDDL（含 O:BAG:SYD: 前缀），
#    在原有 ACL 后追加 用户SID 的读 ACE；SID 用 whoami /user 查询。
#    用普通批处理文件执行最稳（PowerShell 多层引号会把 SDDL 拆碎）：
wevtutil sl Microsoft-Windows-Sysmon/Operational ^
  /ca:"O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x1;;;BO)(A;;0x1;;;SO)(A;;0x1;;;S-1-5-32-573)(A;;0x1;;;你的用户SID)"

# 5. 验证通道可读
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 5
```

- 采集器通过 Windows 事件日志 API（`wevtapi.dll` 的 `EvtSubscribe`）订阅，不轮询 PowerShell（设计文档 §4.3）。
- 工具只在启动时用 `EvtOpenChannelConfig` 检查通道是否存在且启用；不存在时返回"未安装 Sysmon：事件通道不存在"，
  而不是静默产出空数据流。
- 只用四类事件：`ProcessCreate(1)`、`NetworkConnect(3)`、`FileCreate(11)`、`FileDeleteDetected(26)`。
  其余事件（含 `ProcessTerminate(5)`、`DnsQuery(22)`）解析器认识但暂不落库。
- 已安装时可用 `sysmon64.exe -c configs\sysmon.xml` 热更新配置，无需卸载或重启服务。

## 不要启用 FileDelete(23)

`configs/sysmon.xml` 只启用 `FileDeleteDetected(26)`。**不要**改成 `FileDelete(23)`：
事件 23 会把每个匹配的被删文件按 `<SHA256>.<扩展名>` 复制到 Sysmon 的
`ArchiveDirectory`，该目录默认就是 `<盘符>:\Sysmon`——不传 `-a`、不写
`ArchiveDirectory` 也会生效。`sysmon64 -c` 里的 `Archive Directory: -` 只表示
未显式配置，不是关闭。一次开发会话曾因此写入 96 GB / 100 万文件，把系统盘占满。

事件 26 提供相同的 `TargetFilename` / `Hashes` / `IsExecutable` / `Image` 字段，
采集器对 23/26 的映射完全一致，关闭归档不损失检测能力。

验证：

```powershell
sysmon64.exe -c            # 输出中应只有 FileDeleteDetected，没有 FileDelete
agent-detector channels    # 当前配置仍含 FileDelete(23) 时会打印警告
```

注意：该目录带 System-only ACL，`dir`、资源管理器、`du` 都可能显示 0 个文件、0 GB
（本次事故中 96 GB 的目录对所有管理员工具都不可见）。判断是否仍在归档看
`agent-detector channels` 的事件 23 告警与磁盘余量，不要相信目录清单。

若历史上已被写入，`<盘符>:\Sysmon` 带 System-only ACL，管理员直接删除会报拒绝访问，
需以 SYSTEM 身份执行（也可以用 `psexec -sid cmd`）：

```powershell
schtasks /create /tn AdSysmonCleanup /tr "cmd /c rd /s /q C:\Sysmon" /sc once /st 00:00 /ru SYSTEM /f
schtasks /run /tn AdSysmonCleanup
schtasks /delete /tn AdSysmonCleanup /f

# 可选：回收大量删除产生的 USN 日志
fsutil usn deletejournal /D /N C:
```

清理前先应用上面的安全配置，否则目录会继续增长。

## 行为归属

Sysmon 事件带 `ProcessGuid` / `ParentProcessGuid`。本工具用 `ProcessGuid` 作为事件的关联标识，
并用进程树（pid + ppid + 启动时间）回溯到 Agent 资产；`ProcessGuid` 会写进事件证据里便于核对。

归属强度遵循固定顺序（设计文档 §4.2）：原生 Hook 直接证据 > 进程父子链 > 同一会话上下文 >
时间 / 工作目录相似（只生成低置信度候选）。无法证明的关系保持"未归属"，界面如实显示。

## Windows 上的 Hook 安装

```powershell
# 先看状态与计划（dry-run，不写文件）
agent-detector hooks status
agent-detector hooks plan claude_code

# 确认后写入（会先备份原配置，只增删本工具自己的条目）
agent-detector hooks install claude_code --apply

# 卸载（只移除本工具写入的条目，先备份）
agent-detector hooks uninstall claude_code --apply
```

- Claude Code：`%USERPROFILE%\.claude\settings.json`，`PreToolUse` + `PostToolUse`。
- Codex CLI：`%USERPROFILE%\.codex\hooks.json`（0.167+ 使用事件 → matcher group → handlers 三层结构）。
- Cursor：`%USERPROFILE%\.cursor\hooks.json`，`beforeShellExecution` + `beforeMCPExecution`。
- GitHub Copilot CLI：`%USERPROFILE%\.copilot\hooks\agent-detector.json`（独立 drop-in 文件，可用 `COPILOT_HOME` 调整根目录）。
- OpenCode：`%USERPROFILE%\.config\opencode\plugins\agent-detector.js`（生成的插件模块）。
- Cline CLI：`%USERPROFILE%\.cline\hooks\PreToolUse` / `PostToolUse`（生成的脚本）。
- Kiro CLI：`%USERPROFILE%\.kiro\hooks\agent-detector.json`（v1 hooks 列表；按文档实现，待实机核对）。

生成命令使用当前 Python 解释器的绝对路径
（`"<python.exe>" -S "<entry.py>" --agent <type> --runtime-file "<hook-runtime.json>" --timeout <秒>`），
不依赖 PATH 或当前工作目录；runtime 描述符由 `serve` 启动时写入。若服务装在别处，可用
`AGENT_DETECTOR_PYTHON` 指定解释器后再安装。`agent-detector hooks doctor <agent>` 可用安装好的
命令做一次真实决策往返自检。

## 已知限制

- **Sysmon 文件事件不完整**：只覆盖创建与配置的删除事件，读取、改名、追加写不在其中（设计文档 §4.1）。
- **Event ID 3 默认关闭**：不显式开启就没有网络连接事件。
- **WSL2 不在首期范围**：发行版运行在子 PID namespace，auditd 不可用；Windows 侧 Hook 也不适用于 WSL 内的 Agent。
  检测方法：`agent-detector channels` 会显示 auditd 不可用；WSL 内的 Agent 进程不会出现在 Windows 进程表中。
- **权限**：读取其他用户的进程元数据可能需要更高权限；工具按最小权限设计，不自动提权。