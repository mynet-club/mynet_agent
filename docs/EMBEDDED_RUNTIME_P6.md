# P6 公共 Agent 运行时与 UTC 会话

本阶段从 Android 提取受管 UTC 会话和启动参数。调用入口在 `mynet/utc_runtime.go`，跨平台生命周期在 `mynet/utc/session`。这两个接口属于 MyNet 产品，不能作为第三方承载或 OpenGNB 的必选依赖。

## 四层职责

| 层 | 入口及职责 |
| --- | --- |
| 业务 API | PairProvisioning、账号资格、配对、授权、额度和默认值。客户端不复制业务裁决。 |
| 公共 Agent | 移动端 EmbeddedUTC 和桌面 localapi/utc_topology.go 继续复用 provision.Client。Agent 选择启动方式、绑定当前身份、同步配置并核对 GNB 应答。 |
| UTC 与 GNB | Core/Ctrl/utcd 负责策略、租约和承载。GNB 产品适配器独立检查实例、代次和出口，执行受管限制。Agent 不签发租约，不直接转发数据。 |
| 宿主 | 注入编译能力和当前 GNB 实例信息，管理 TUN、socket 保护、启动时限、取消、网络事件、原生库启停及资源回收。不得拼装 UTC 文件路径或推断授权。 |

## 调用契约

每个宿主保留一个 EmbeddedRuntime。只有启动归属线程可以调用 Prepare，宿主必须先结束上一条隧道。不能把多个隧道的回调广播到当前会话。

1. GNB 创建后、业务 worker 启动前，传入 GNB 的目录、boot、受管状态及宿主是否支持嵌入式 utcd。先判错误。仅无配置、无外部历史且 GNB 未受管时返回普通启动。未知历史、缺失必需能力、已暂停、身份不符或配置不可验证均拒绝。不得删除历史恢复普通模式。
2. 受管启动返回非零 Generation 和 ConfigPath。该路径由 Agent 确定，仅供当前宿主启动 utcd。Generation 在同一 Owner 内递增，与 GNB boot、配置代次和租约代次相互独立。不可跨进程持久化。进程重启仍须校验 GNB boot、PID、节点 ID、租约及桥。
3. 将本次 Generation 捕获进任务，Tick 时原样传回。Waiting 表示尚未取得完整确认。首次等待租约和桥仅限启动窗口，过期不放行。Ready 还需宿主验证当前 GNB APPLIED 和 utcd 仍存活才可启动业务。续租等待应答时仍由 GNB 对现有策略的有效期及撤销独立把关。Stage 只作诊断，不能用来放行业务。Ready 也不能证明真实载荷已通过。
4. 过期回调返回 Rejected，不影响当前会话。当前会话失去身份、utcd 结束、运行中丢桥或出现未知状态时拒绝继续，恢复相同账号也不会复活该代。宿主停止原生资源并调用 Stop(Generation)，包括取消、超时或中间步骤失败的路径。Stop 等待进行中的 Poll 和 Worker.Stop 完成，重复停止和旧代停止无效。Worker 不得回调同一个 Owner 造成重入。
5. 身份读取复用 domain.DecodeModeFile 和 shared/creds，以账号、租户、节点、目录绑定，刷新令牌值不改变身份。启动和轮询前后都复核，配置写入沿用 Current 检查。宿主切换身份前仍须停止并等待旧会话，轮询不能观察两次读取之间的瞬时切换。停止屏障限于本会话的同步写入，不包括独立的用户开通请求或宿主心跳。

## 六端复用范围

- Android 和 iOS 可复用 Go 会话和 Unix 嵌入式适配。Android 已接 JNI，iOS 仍需在 Network Extension 验证目录、凭据可见性、进程限制和取消。单对端与文件锁属于当前嵌入式适配。
- macOS、Linux、Windows 和 OpenWrt 继续使用 mynetd 的现有控制面。session 包不依赖 cgo、Unix 文件锁或平台 SDK，可接其他 Worker。桌面多对端协调器不改为单对端。Windows 不能据此认定已支持 Unix 嵌入式执行。OpenWrt 的编译检查不等于固件验证。
- 下一批迁移 Android mobileAgent 内 WebSocket、心跳、bundle 下载和回调取消。应把网络任务绑定到账号和节点对应的上下文，先取消并等待旧任务退出，再允许新任务写入。单独覆盖下载中注销、切回同一节点和旧事件晚到。此处的同步 Stop 不能代替后台任务的退出验证。

## 首批验证

Luna 批次 P6。本机 race 通过 session、endpoint、provision、mynet 的 TestEmbeddedRuntime 和 Android agent_bridge。用例覆盖进行中 Poll 与 Stop、旧 Tick/Stop、打开和轮询中身份切换、未知状态、令牌轮换、同租户换用户、切租户、切节点、注销、替换目录、本机 ID 不符、历史保护与暂停。endpoint 夹具另验到期、桥失效、应答和续租。未做线上吊销或跨账号真机验收。

Linux 编译机对 session/provision 构建 android/arm64、ios/arm64、darwin/arm64、linux/amd64、windows/amd64、linux/mipsle，另对前四项构建 mynet 包。仅为包级验证。Android 开关两种 APK 构建记录见 Android 仓 docs/ANDROID_P4_P5.md。
