# Agent 配套升级演练 · 2026-12-13

本机为 macOS arm64。使用独立的用户级 launchd 任务和 console 模式，隔离安装目录与 MYNET_HOME。通过 Go overlay 将测试服务的标签、plist、launchd 域、健康端口和验签公钥指向临时环境，并记录执行器输出。使用真实的 mynet 和 Embed mynetd，临时密钥签名的 mynet_lite 归档和本地 HTTP 分发源。测试版本仅用于演练。

| 操作 | 观察结果 |
|---|---|
| MCP check_upgrade → run_upgrade，组件 agent，显式确认 | 首次发现路由与管理器重复获取同一把锁，修复后成功排队 |
| v0.0.1 → v0.0.2 | 重启后通过 Local API 与 MCP 观察窗口，状态 committed，两个文件逐字节匹配目标包 |
| v0.0.2 → v0.0.3 | 签名及版本探针正常，测试守护进程在实际启动时退出 42。90 秒健康超时后恢复 v0.0.2，MCP 返回 rolled_back，两个文件逐字节匹配原包 |
| 再检查 v0.0.3 | 命中拉黑记录，没有重新安装。修正状态中残留的候选版本后再次检查，返回 up_to_date 且未列出故障版本 |
| 更新测试基线后 v0.0.2 → v0.0.4 | 重新编译并装入包含清理修复的 v0.0.2，再通过 MCP 升级。状态 committed，两个文件匹配目标包，临时目录和 launchctl submit 的 KeepAlive 任务均已移除 |

测试后注销测试服务并删除临时密钥、归档和状态。系统域原服务仍以原进程运行，8096 MCP 可访问。此次未验证系统域 LaunchDaemon 的权限与签名、真实 CTL、生产密钥、隧道与中继恢复、断电恢复或其他平台。
