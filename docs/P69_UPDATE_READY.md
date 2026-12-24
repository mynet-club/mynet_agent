# P6.9 六端统一小版本方案

**源码已冻结，Beta 候选待构建。** 本次只查本机，未查询线上版本、签名渠道或设备。以同目录 P69_SOURCE_LOCK.json 的完整提交、树和 GNB 导出例外为准。P69_UPDATE_PLAN.json 列明组件、目标和依赖。P69_HANDOFF.md 可整份交给执行 Agent。冻结点先于本说明，先保存交接资料，再创建干净检出。

| 范围 | 候选输入与决定 |
|---|---|
| macOS、Linux 各 amd64/arm64，Windows amd64 | Agent、GUI、Desktop、Tray 统一 0.5.0-rc.18。Tauri 三处版本在独立分支 p6.9-version-prep；GUI 包版本 2.2.0 不作为渠道版本。宿主按原生整包策略升级 |
| Updater | 1.1.5，保持清单最低 1.0.0。提前独立升级并确认重启。未升级的旧规划器不能假定已有新规则 |
| GNB / UTC | 维持 1.6.9.2 / 1.3.0-rc.17 兼容基线。核验已有签名包及来源，缺件先阻断相应组合。矩阵产生的同版本输出仅供隔离核验，禁止覆盖或重复上架。GNB 历史误标白名单不扩展 |
| OpenWrt | 受管 Agent、Updater 同上，LuCI 2.2.2。原生 Agent 0.5.0、LuCI/meta 2.2.2、GNB 1.6.9.2，release 取 261224141 和已用最高值加一的较大者。23.05、24.10 用 ipk，25.12 用 apk，各 x86_64/aarch64_generic |
| Android | arm64-v8a，1.6.10-rc.18，显式 versionCode ≥10612 且超过最高记录；核对 16 KB 对齐、包名和原签名 |
| iOS | 0.1.0 (4)，App 和 PacketTunnel 同步，保留 App Group、扩展权限与原签名。若 4 已用，先更新两处并重锁 |
| API、CTL、Xfer | API、CTL 只读参照。Xfer 全部排除。不得以脏目录作构建输入 |

## 升级与恢复

先复核签名索引及版本上限，再单独引导 Updater。检查 GNB、UTC 兼容性后切换 Agent，再切换 GUI，或规划为同一兼容事务。新 GUI 要求 LocalAPI ≥1.5.0 且 <2.0.0。Desktop、Tray、LuCI 保持 ≥1.0.0 且 <2.0.0。Agent 需要 gnb_proto ≥1.6.0 且 <2.0.0 和 p2_proxy；utc_proto 可选，已装须 ≥2.0.0 且 <3.0.0。整包推荐集按脚本保留 UTC。移动端、OpenWrt 原生渠道分开处理。

失败时停止扩散，先恢复匹配 GUI 或联合回滚，使用 ExecutorV2.Rollback 恢复 previous，核实代号、哈希、进程和身份。Updater 单独走备份恢复。原生包使用匹配 SDK、架构、签名的已知良好版本和带外恢复路径。禁止卸载清身份或绕过防降级。已发渠道仅可用更高 sequence 的签名纠正。本轮未授权任何设备操作。

## 证据界限

前轮本机临时索引目录为 /private/tmp/p69review.esPhqFBr（含初始失败）、p69fix.bRprjHlv、p69final.eFhR7mir、p69gui.gMzYYTyz、p69jni.y4fblzt4（后四项同在 /private/tmp）。初始失败已在增量记录复核。此次完成源码、差异、提交守护、plist 和锁一致性检查。未对最终树运行编译或测试。线上版本占用、签名、SDK、最终增量回归、各目标产物与实际回滚是后续门禁。
