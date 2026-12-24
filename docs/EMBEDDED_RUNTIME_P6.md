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
5. 身份读取复用 domain.DecodeModeFile 和 shared/creds，以账号、租户、节点、目录绑定，刷新令牌值不改变身份。启动和轮询前后都复核，配置写入沿用 Current 检查。宿主切换身份前仍须停止并等待旧会话，轮询不能观察两次读取之间的瞬时切换。UTC Stop 限于本会话的同步写入。独立的用户开通请求有自己的身份复核，心跳由下文的控制面运行时负责。

## 六端复用范围

- Android 和 iOS 可复用 Go 会话和 Unix 嵌入式适配。Android 已接 JNI，iOS 仍需在 Network Extension 验证目录、凭据可见性、进程限制和取消。单对端与文件锁属于当前嵌入式适配。
- macOS、Linux、Windows 和 OpenWrt 继续使用 mynetd 的现有控制面。session 包不依赖 cgo、Unix 文件锁或平台 SDK，可接其他 Worker。桌面多对端协调器不改为单对端。Windows 不能据此认定已支持 Unix 嵌入式执行。OpenWrt 的编译检查不等于固件验证。

## 首批验证

Luna 批次 P6。本机 race 通过 session、endpoint、provision、mynet 的 TestEmbeddedRuntime 和 Android agent_bridge。用例覆盖进行中 Poll 与 Stop、旧 Tick/Stop、打开和轮询中身份切换、未知状态、令牌轮换、同租户换用户、切租户、切节点、注销、替换目录、本机 ID 不符、历史保护与暂停。endpoint 夹具另验到期、桥失效、应答和续租。未做线上吊销或跨账号真机验收。

Linux 编译机对 session/provision 构建 android/arm64、ios/arm64、darwin/arm64、linux/amd64、windows/amd64、linux/mipsle，另对前四项构建 mynet 包。仅为包级验证。Android 开关两种 APK 构建记录见 Android 仓 docs/ANDROID_P4_P5.md。

## P6.2 节点控制面

`mynetd/embedded.Runtime` 负责嵌入式节点通信。它与上面的 UTC 同步会话有各自的代次。前者可在 VPN 未连接时收取配置，不把 WS 在线或 HTTP 心跳成功解释成某个对端的数据链路可用。后者仍须独立核验租约和 GNB 策略。

### 宿主调用顺序

1. 每进程使用一个 Runtime，宿主先设置独占的 MYNET_HOME 并启动本地服务。Start 注入平台名、设备名、接口名和同步 Apply 函数。未绑定节点时允许启动，等待有效的在线模式及节点身份。缺少匹配的节点元数据时不会借用另一个目录的身份。
2. 登录、登出、重新认领、切节点和改网关必须通过 Change 串行执行。它先摘下旧会话，取消请求并等待写入任务退出，再执行变更，最后从实际配置重新加载。变更回调和 Apply 均不可重入生命周期方法。回调失败时仍按实际文件重建，接口不负责回滚外部业务。
3. 认领后使用 ChangeGeneration 返回的代次调用 SyncGeneration。代次零表示无会话。手工 Sync 在入口捕获代次。VPN 启动时捕获匹配节点的代次，后续 UpdateVPN 传回原值。重复返回同一节点也不能复用旧代次。Status 只返回当前代快照，BundleRevision 在该代内递增。
4. Stop 取消巡检、WS、心跳、设备上报和配置下载，等待已进入的同步 Apply 返回。调用方取消等待与停止运行时语义不同。已经开始的文件替换或投影可能在停止期间完成，Stop 返回后旧代不再写入。不得在 Apply 内另开未托管的写入任务。
5. 无账号、无节点的宿主工作可单独使用 Tasks。Go 和 Do 共用取消信号，Stop 关闭入口并等待在途工作。每次重新启动都创建新组。不得把节点业务放入这类长寿命任务。

### 行为和边界

- 作用域包括应用目录、缓存目录、账号、租户、节点、节点目录和有序网关列表。复用 shared/creds、domain.DecodeModeFile、节点签名接口和桌面 transport.Client。正常令牌轮换不改变账号。缺少用户凭据时保留已有的免登录扫码节点能力，损坏的凭据或不同租户拒绝。登出不删除节点身份。代次隔离防止旧任务复用新上下文，不代替 API 对节点归属的裁决。
- 每代一个 WS 连接循环、一个心跳循环、一个配置与设备上报循环。连接、配置变化和 VPN 状态变化只通知各自会话。通知队列容量各为一，重复通知合并，手动请求单独应答。WS 重连沿用 transport 退避，心跳周期 30 秒，请求上限 10 秒。配置请求上限 20 秒，响应体限制 4 MiB。连接建立后补拉一次，未实现的远程隧道命令明确拒绝。
- 共享 mynetd/bundle 的结构检查和原子文件替换。嵌入端另外要求 node.id 以及非空的 GNB identity.node_id 匹配当前节点。checksum 仍沿用桌面告警策略。仅在本代成功应用且本地配置存在、bundle 内容摘要相同的情况下使用 ETag。无条件请求收到 304 则拒绝。旧版磁盘 ETag 不作为嵌入端依据。
- 为兼容现有执行器，当前投影输入仍位于 var/bundle.json。先校验，后替换，最后同步执行 Apply。应用失败不会推进修订号或记录新 ETag，下次请求全量拉取。原子替换不代表跨多文件投影具备事务回滚能力。切换期间不能让其他进程并发改写同一工作目录，巡检无法识别两次读取之间的外部 A→B→A。
- API 继续负责业务资格及配置生成，公共 Agent 负责任务和状态同步，UTC/GNB 负责原有策略执行与数据面，宿主只注入权限、平台事实、投影入口和生命周期。Android 使用该运行时。iOS 仍须在 Network Extension 验证后台时限。macOS、Windows、Linux 和 OpenWrt 不额外启动第二套连接，原 mynetd 复用相同的传输和配置文件处理代码。没有新增服务端、UTC Core 或平台 SDK 依赖。

### 后续整批回归入口

在工作区根目录执行以下命令。结果按包和用例保存，测试执行者提供日志路径与简报。只有退出码、缺少目标用例或测试全部跳过均不能判通过。命令行的 cd 和 go test 必须以 && 分开，使用 tee 时开启 pipefail。

```bash
set -euo pipefail
root="$PWD"
(cd "$root/mynet_agent" && go test -race -count=1 -v ./mynetd/embedded ./mynetd/bundle ./mynetd/transport ./mynet/utc/session)
(cd "$root/mynet_agent" && go test -race -count=1 -v ./cmd/mynetd -run 'Test(Bundle|FetchBundle|Heartbeat)')
(cd "$root/mynet_android/agent_bridge" && go test -race -count=1 -v ./...)
```

必须单列 TestSwitchJoinsApplyAndQuarantinesOldEvents、TestLateHeartbeatCannotPublishAfterStop 和 TestStopWaitsForEnteredApply 的执行结果。跨平台构建由 Linux 编译机单独记录目标、包、实际产物检查与清理情况。无需把全量日志传给主任务。

### 2026-12-24 P6.2 验收结果

基线 Agent 3225c3d、Android 59930cd。Luna 同批执行，废弃仅有退出码的初版回执。核对逐包 race 日志共 45 个顶层用例通过、0 跳过。其中 embedded、transport、UTC session 合计 22，cmd/mynetd 定向 21，Android Bridge 2。bundle 包无独立测试文件，由桌面和嵌入端调用链覆盖。

新增 7 个用例通过，覆盖停止取消下载、等待已进入的 Apply、同租户换账号、节点切换后回到原节点、旧代手动请求和统计、迟到的 WS 事件和心跳、通知合并、错误节点拒写、应用失败后重新下载、ETag 304 以及任务组停止后拒绝新工作。WS 事件通过 HandleFrame 注入，HTTP 使用本地夹具。没有对生产服务执行登录或认领。

编译机对 mynetd/embedded 和 mynetd/bundle 完成 android/arm64、ios/arm64、darwin/arm64、windows/amd64、linux/amd64、linux/mipsle 包级编译。Android APK 验证见宿主仓库。尚未实测六端运行、生产网关重连及真机业务。

### 2026-12-24 P6.2 下载期间的生命周期屏障

以 98f79b3 为基线，新增 `TestRetireDuringDownload`。在独立临时目录使用测试身份和回环 HTTP 服务，运行公共 Agent 的签名请求、响应读取、配置校验、原子缓存和任务管理。Apply 以调用计数器观测。覆盖同租户同节点换账号 a/42 → b/42、同账号换节点 a/42 → a/43、Stop 后重启 a/42。未在生产服务创建账号或变更授权。

每项先下载并核对完整配置，再由服务端发送第二份有效配置的前 32 字节并刷新，保留响应尾部。Change 或 Stop 返回且旧请求报错后释放尾部，确认旧代 SyncGeneration 被拒绝、磁盘文件身份和修改时间及内容不变、Apply 仍为 1 次。停止时可见代次为 0。新代次为 2，初始 BundleRevision 为 0，第三次请求写入新内容，累计 Apply 为 2。测试验证旧任务不能覆盖缓存，切换本身不会清除先前已经写完的缓存。

- Mac 执行 `go test -count=1 -race -v ./mynetd/embedded`。Android arm64 由编译机使用 NDK 27.2 和 go test -c 构建，同批将 testdata 与测试二进制放入手机临时目录，按仓库相对路径从 mynetd/embedded 运行 `../../proof -test.v -test.timeout=90s`，结束移除。手机二进制 SHA256 为 `c02c7ffa8765f9c547a8877693a2582e925e3901b7501c54887d2f3ca592c9db`。
- 两端各通过 8 个顶层用例，含上述 3 个子用例，0 失败、0 跳过。TestSwitchJoinsApplyAndQuarantinesOldEvents、TestLateHeartbeatCannotPublishAfterStop、TestStopWaitsForEnteredApply 两端均 PASS。Android 真机执行未启用 race。生产手动下载与业务联测另见 Android 仓库 ANDROID_P4_P5.md。

## P6.3 六端配置同步与 iOS 控制面

### P6.2 复核

Agent 3d5e24a 和 Android 6d53546 已覆盖 Android 生产手动下载、真机隔离目录中途换账号、换节点、停止后迟到响应及重启。UTC 反向差额与受管路径不接纳的 300 字节转发通知逐帧吻合。上述生产数据来自 P6.2。P6.3 复核发现 iOS 仍有独立下载和心跳循环，原桌面下载向 Validate 传空节点且直接信任磁盘 ETag。

### 六端现在共用什么

| 宿主 | 本轮接入 | 保留的边界 |
| --- | --- | --- |
| Android、iOS | mynetd/embedded.Runtime 驱动 WS、心跳、设备上报、配置和代次隔离。两端桥都通过 MynetAgentUpdateVpnStatsV2 传原代次 | 生命周期、设备事实、DNS 和 TUN 等系统适配。iOS 使用 App Group 文件锁协调写入 |
| macOS、Windows、Linux、OpenWrt | cmd/mynetd 的 bundleStore 通过同一 mynetd/bundle.Cache 下载，身份取自实际签名客户端 | 原 daemon 的启动、指令、连接、配置执行顺序及多对端协调器，未叠加移动控制循环 |

1. API 生成配置并裁决资格、授权和配对。公共 Agent 负责签名请求、校验、缓存和同步。UTC 与 GNB 保持策略、租约、承载和出口限制。宿主提供平台事实、共享目录互斥和同步执行入口。未修改 API、UTC、GNB，也未给 iOS 新增 UTC 数据面能力。
2. Cache 每个串行下载器独占。Target 要求节点、路径、身份复核和同步提交回调。200 先核 node.id 及非空 gnb.identity.node_id，仍按原规则对 checksum 告警。每次验证上下文和身份，原子写入后提交。提交失败不复用新 ETag。只在同一作用域的本地内容摘要匹配且投影可用时允许条件请求，收到 304 后再次检查。文件变动、无条件 304 或迟到身份均报错，不尝试应用旧包。
3. 桌面签名对象变更即清空内存校验器，包含同节点换钥。重试发送前核对原签名对象。请求期间不持身份锁，下载后持读锁完成复核、落盘和更新旧工具需要的 bundle.etag。缓存与标记使用 0600，缺 ETag 时移除旧标记，重启首次全量下载。桌面提交仅保证下载落盘，执行器仍由事件生命周期调度。嵌入端提交完成包含同步 Apply。
4. 共享目录的 LockProjection 只在下载后获取，保持至提交返回。等待期间允许取消。若另一写者已原子替换输入，旧响应被拒绝，下次同步重新拉取。该保护覆盖协作写者。它不负责回滚多文件投影，也不解决两个进程间未被观察到的瞬时 A→B→A。

### 验收记录及下一步

2026-12-24，基线 Agent 3d5e24a、Android 6d53546、iOS b2d2947。脚本冻结源码并批量执行，按 RUN/PASS 名称、包级 ok、退出码、目标架构及源码摘要复核。

- Mac 上 go test -race -count=1 -v 运行 mynetd/embedded、mynetd/bundle、mynetd/transport、mynet/utc/session、cmd/mynetd，共 130 个顶层用例通过。最初缺少环境参数而跳过的 TestUTCBridgeLaravel 已在临时 API 0f5668a 副本、内存 SQLite 和本地 utcd --check 下通过。TestSwitchJoinsApplyAndQuarantinesOldEvents、TestLateHeartbeatCannotPublishAfterStop、TestStopWaitsForEnteredApply 均 PASS。新增下载锁取消、身份变化、并发替换、304 期间缓存被删、换钥和 401 热重载重试反例通过。
- iOS 首次构建缺失 fetchMu，补齐后通过。移动桥并发测试出现 18096 端口占用，改用系统动态端口并同时复测，iOS 4 项、Android 3 项通过。最终 137 个主机顶层用例无失败和跳过。
- 编译机逐项核对两个公共包的 Go 归档目标，android/arm64、ios/arm64、darwin/arm64、windows/amd64、linux/amd64、linux/mipsle softfloat。四个 daemon 产物分别核对 Mach-O、PE、ELF x86-64 和 ELF MIPS。Android 桥 ELF arm64 和本机 Xcode 无签名 iOS arm64 App、PacketTunnel 均已构建。
- Android 设备执行独立 embedded 测试二进制，SHA256 d304ada1f47a88d8aeb46b2e7c34fe4a0e3714b7828c3e6b586b8ca09234ab47，8 个顶层用例通过，3 个下载中断子用例均保留原文件、时间及内容。设备临时目录已删除。未更新手机 APK 或替换运行中的 daemon。
- 下一步优先验证 iPhone 主 App 与扩展并发、挂起及恢复、共享凭据可见性、锁竞争和内存上限，明确跨进程连接归属和同身份重认领代次。桌面补多节点切换与执行器联测，OpenWrt 补固件实机，再推进 P7 DNS 规则与报文路径。六目标构建不代表六端运行验收。
