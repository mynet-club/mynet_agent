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

## P6.4 控制面交接与身份隔离（2026-12-24）

### 基线与契约

复核 Agent fcd3b11、iOS ba7e575、Android e45e3fa。P6.3 原始记录的 130 个主机用例及修正端口后的两个桥 4+3 项、Android 独立二进制 8 项与文档一致。原 iOS 端口冲突批次失败，不能计入。旧 Android 制品本体未留存，构建端与设备的 SHA256 日志一致。本轮另行冻结制品。API 0f5668a、GNB 80c00fa 和已核清的 UTC 计数未改。

- 六端复用 bundle.Cache。移动端另共用 embedded.Runtime。四个 daemon 共享 cmd/mynetd 的签名客户端、transport、事件调度和外部 mynet 执行器。设备在线、链路连通和配置投影成功分别判断。API 仍裁决授权，宿主不生成授权，不实现第二套业务规则。
- 跨进程身份变更须在 projection.lock 内调用 ChangeEpoch。先原子写 changing，再执行变更，最后写 128 位随机代次，即使变更报错也退役旧代。未迁移文件允许首次读取，损坏或中断标记拒绝启动会话，下一次显式身份变更可恢复。绕开此入口的外部写者不受代次保护。会话检查共享状态，下载提交在锁内重查。进程内 generation 只用于原进程回调。
- PacketTunnel 持有 tunnel.control 时优先运行自动 WS、心跳、上报及下载。App 转为被动，仍可显式同步。共享状态每 2 秒复核。首次双进程实验稳定后单连接，但交接峰值为 2。现由 EnterControl 在连接前登记 App，所有任务退出再撤销；扩展最多等 3 秒，防止挂起或崩溃的 App 永久挡住 VPN。正常交接的双进程回环测试峰值 1，三次接管各一次连接、心跳和拉取。超时接管不能保证旧 TCP 已消失。手动与自动请求也未跨进程合并。8096 独立竞争，不决定控制面归属。
- 桌面 401 热重载原先能用新节点重签旧载荷，且较慢的重载能覆盖较新的签名对象。现在按原对象核对响应、备选网关与换钥提交。同节点仅无条件无载荷 GET 可重试，写操作及有归属的 bundle 不重放。命令回执取当前签名。发现跨节点时停用原客户端、取消该节点 WS 和心跳上报、拒绝后续执行，须由宿主重启 daemon 并复核绑定。未提供进程内跨节点无缝切换，未保证外部文件变化立刻可见或已启动的子进程即时退出。
- 启动与推送的配置执行串行。refresh-config 失败后不重载旧投影，下一次成功补拉即使返回 304 也重试投影，成功后 304 不重复执行。入队与释放忙状态共用互斥，避免迟到事件留在无人消费的队列。此恢复只覆盖投影失败，驱动 reload 与路由执行失败仍需单独验证。

### 六端能力矩阵

| 平台 | 公共能力接入 | 本轮编译 | 本轮自动化 | 设备实测及缺口 | 宿主职责与下一步 |
|---|---|---|---|---|---|
| Android | Cache、Runtime | arm64 公共包、Go 桥 | Mac 桥 3、手机 10 | Android 17 隔离二进制，未换 APK，未复验生产 VPN | JNI、TUN、socket 保护；补真实多账号 |
| iOS | Cache、Runtime、共享代次与控制权 | arm64 签名 App 和扩展 | Mac 桥 6，含双进程 | iPhone 13 见下；未换真实账号、未切物理网络 | App Group、NE、8096；补挂起与超时接管 |
| macOS | Cache、daemon | arm64 | daemon race 44+3、移动公共运行时 10、配置和 UTC 19 | Mac 本机隔离目录及回环，未替换常驻服务 | launchd、网络权限；补真实账号和执行器联测 |
| Windows | Cache、daemon | amd64 PE | Windows 10 隔离测试，最终 3 项含 5 个签名子例 | 原服务未换，未做在线切换 | SCM、驱动；补服务重启和迟到任务 |
| Linux | Cache、daemon | amd64 ELF | 编译机隔离测试，最终同 Windows | 未在独立业务机跑 systemd | systemd、路由；补在线联测 |
| OpenWrt | Cache、daemon | arm64 带 openwrt 标签；mipsle 仅公共包矩阵 | arm64 VM 5 项含 5 个签名子例 | 24.10.1 固件 VM 中替换服务、重启、恢复，非物理路由器，无 WAN | procd、UCI、LuCI；补网关恢复和物理机 |

Windows/Linux 首批各 4 项，后续签名改动仅补测下载中换签、401 和签名转换，不重复累计。Mac 五步模式切换用实际配置存储与被动 Runtime，在同账号换节点、同租户换账号、跨租户再回 A 后拒绝旧代 Sync 和统计。UTC 协调器、撤销补偿和多对端信任为隔离用例，未运行公网拓扑。

OpenWrt 使用原盘只读 backing 和一次性 overlay，仅回环 SSH。procd PID 2560 → 3804 → 3923 → 4113 → 4250（恢复）。新版 RSS 14080–14208 KiB，停后 PID 与 8096 均消失。GNB 进程、路由、规则及网络、DNS、防火墙摘要保持一致。未验证在线 WS、心跳、配置应用、代理流量、整机重启或物理 MIPS。

### 本地证据与复核方法

本轮分模块冻结。移动桥及公共包取第一轮交接修复后的输入，daemon 在随后修改了 backclient、main 和对应测试，重新冻结并补测；随后新增模式切换和等待交接期心跳测试，移动端以 lease 批次为最终输入。版本以各批 inputs、补丁和源码清单为准。本机私有临时目录不会随仓库分发。

- /private/tmp/p64.LQB3rpUo 下 final/{cross,apple,mynet_ios,mynet_android}.log、daemon/{race,linux_run,windows_run}.log、executor/raw.log 与 recovery/{recovered,modes}.log。Windows 初次目录解析被 SSH 提示和 PowerShell XML 干扰，首次未跑用例，复用同 SHA 制品补验并删除临时目录。daemon race 44 项之外，executor 另有 3 项覆盖 WAN 统计、用户断开意图和配置互斥。
- final/host.log 被协调器批次同名输出覆盖，只能用于其实际记录的 shared/config、utc、endpoint 三包。逐个比对 RUN 与 PASS，19 个顶层、6 个子例。原 embedded 的日志作废，按留存的 embedded.test SHA256 核验后在原包目录重跑该二进制，8 个顶层和 5 个子例。结果均无失败或跳过，不能据此宣称六端全量测试。
- /private/tmp/p64desk.3tsz8xaR 为最初 Windows/Linux 四项。/private/tmp/p64vm.EpDwjWi0 保存固件 build、isolated、exercise、close 脚本和原始记录。/private/tmp/p64inv.ZsZmg3dO 保存设备盘点、签名和脱敏采样。
- 后续从被测包目录用 Python 3 调用 scripts/tests/p64_evidence.py，传入测试二进制绝对路径、必跑用例名、--manifest 源码清单和 --sha256 制品摘要。每次新建私有目录，核查每个 RUN 都有对应 PASS 且无 SKIP/FAIL/race、退出码为零、末行 PASS。此工具只校验本次 Go 二进制执行，设备业务和恢复另取证。


### iPhone 与移动端最终补测

iPhone 13（iOS 27.0.1）使用匹配 App Group 与 Network Extension 的开发签名，临时 Swift 探针只采样布尔状态、进程、代次、计数与内存。probe/takeover/finished.txt 记录主 App 5410 单独连接，扩展 5418 接管后主 App 被动，主进程退出后扩展继续心跳，重启的 App 5431 未抢 WS。扩展独立时 8096 连续 7 个约 1 秒样本无法连接，之后恢复，符合扩展 10 秒重试策略。探针测的是 TCP 可达性。扩展足迹峰值 13,502,184 字节，主 App 23,889,736 字节，仅代表短测。

初测 VPN 停止在 disconnecting 约 19.94 秒，原定重连未执行，不能计通过。stop/takeover/diag.txt 显示状态队列、Swift socket、主循环与 primary worker 已退出，等待 index worker 未返回。iOS 仅在两个索引 worker 编译单元适配批量发送，收到停止标志后跳过剩余带间隔的发送，保留 worker 退出等待和正常资源回收。未改上游协议或 UTC。主机 C 夹具验证正常发送、停止跳过 1024 次、重启恢复。next/takeover/diag.txt 首停命中取消分支，索引等待约 376 ms，完整停止约 637 ms。重连后第二次命中同一分支，停止约 414 ms，见 next/takeover/diag2.txt。

另查到 VPN 开始事件可在交接完成前唤醒心跳。现由公共 Runtime 获取控制权后启动心跳，等待时保留信号。lease/{host,cross}.log 各 10 个顶层和 5 个下载子例通过，含 TestHeartbeatWaitsForControl 和 TestModeStoreSessionIsolation。lease/mynet_ios.log 复核接管峰值 1。lease/apple.log 与 apple-artifacts 对应未注入探针的签名构建。真实进程采样不能证明服务器从未收到重复请求。

最终 iPhone 批次在 p64inv.ZsZmg3dO/lease。与签名构建共用同 SHA 的 Go、GNB 静态库，仅加入 Swift 观测和启停。App PID 5529 前台→后台→前台，扩展 5532 获锁、App 标记尚在的 3 个样本均未连接、未心跳、未下载，交接后依次 WS、心跳、revision=1。停止约 504 ms，主 App gen3 恢复。9 个观测断言通过，短测扩展峰值 13,764,280 字节。恢复时探针导出文件已不存在，同版本签名备份覆盖安装后主程序 PID 5575、未见扩展。无法逐字节比对设备初始安装包。前后台转换不证明系统长期挂起。

### 收口判断

P6 尚未收口。P6.5 优先验证挂起、网络切换、连续启停与内存压力、跨进程切换凭据；桌面补绑定重建、后台任务退出和多节点执行器的在线验收；OpenWrt 在具备可恢复 WAN 和合法身份的隔离固件环境测试掉线重连、缓存和重启。优先提取 daemon 节点会话退出屏障及投影完成确认，再进入 P7 DNS。iOS UTC 数据面不在本阶段。

## P6.5 节点会话与业务切换（进行中）

### 生命周期与身份

- 移动端保留 embedded.NewTasks 接口，底层与 daemon 复用 mynetd/lifecycle.Tasks。Cancel 停止准入并发出取消信号，Stop 由外部所有者等待已准入工作退出。任务本身不得等待自己。
- daemon 按节点串行建立会话。绑定校验通过后才发布回写入口，失效后撤销入口、取消任务并等待退出，下一轮重新读身份和验证绑定。只设置 MYNET_NODE_ID 不能再在缺签名身份时启动 WS。每代独立持有心跳、事件、缓存和执行器回调。已进入系统变更的子进程允许在原有超时内结束，避免半途打断驱动重启。
- PinMode 以 mode.json 的文件身份、修改时间和大小识别原子替换。每秒检查一次，在请求、响应、缓存提交和进入执行器前再检查。即使 A→B→A 回到同一节点，替换的文件也应使旧会话失效。相同内容重新保存也可能触发重连。它不能识别仅凭据变化、没有重写 mode 的业务交接，也不提供跨进程事务锁。
- 本地 API 在开始服务前固定回调。代理和共享 POST 在执行本地操作前捕获会话，切换后禁止借新身份回写。代理中途失效返回 409。已接受的本地操作不自动回滚。缺少会话标记的外部迟到命令结果仍需端到端协议验证。
- CLI 下载复用 bundle.Validate 和 0600 原子写入。在线投影校验 active、包节点及 GNB 身份，不再让旧包改写 mode，预演也不例外。配置投影、reload 与路由刷新共用写锁，失败停止后续步骤。下一次成功追平即便返回 304 也补偿未完成的投影。启动恢复等待本代成功，禁止超时后直接套用旧配置。
- 仍需验证文件检查与实际写入之间的跨进程竞争、同节点独立换账号、启动与首次连接并发下载、长时间离线后的恢复。WS 重连仍进行条件请求，以覆盖启动下载到连接建立之间遗漏的通知。

### P6.5 证据与验收边界

按最终通过的包计数，macOS arm64 主机 race 855 个顶层测试通过、1 个 TestUTCBridgeLaravel 跳过。子测试不重复计数。make guard 通过。首轮脚本设置全局配置与数据目录造成测试间串扰，另有夹具日志回调为空、执行中断。第二轮有未使用 import 和卸载预演受继承路径影响。保留失败记录，只采用以下独立包的完整结果。

| 本机 /private/tmp 下证据目录 | 采纳的原始记录 |
|---|---|
| p65-run.8hnMXxKm | race.log 中 lifecycle 2、bundle 2，其余不采纳 |
| p65-run.8tz9cg24 | race.log 中 utils 40、embedded 10、localapi 193，guard.log |
| p65-supp.AufUUKfq | cmd.log 111 通过、1 跳过，mynet.log 497 通过。含 HTTP 取消、晚到响应、304 补偿 reload/route、旧包拒绝和预演保护 |
| p65-artifacts.51DDxCa3 | artifacts.txt 记录测试制品摘要和架构 |
| p65-daemonbuild.WeEYiLx5 | build.sh、results.txt、remote-artifacts.txt。编译机生成 darwin/arm64、windows/amd64、linux/amd64、openwrt linux/amd64 四个 daemon，未据此推断设备通过 |
| p65ios.STeoVL | P6.4 双库及探针。56.08 秒后台 560 条样本，心跳推进，未采到双活，两轮停止后主 App 接管。8096 仅 305 次 TCP 成功，仍未通过。早期锁屏失败日志被重试覆盖。原包恢复，详见 iOS README |

Android 未重新部署。Mac 未找到第二个已授权且可用的业务身份，nodes/switch 只切焦点。Windows、Linux 本轮未取得真实多身份业务证据。A→B→A 文件替换、迟到回调及代理/共享写回均为隔离夹具，不能代替真实租户、账号、节点或网关验收。

OpenWrt 补验使用 3f326a4 在编译机另建 linux/arm64 openwrt 制品。24.10.1 aarch64 隔离 VM 完成 procd 停止、启动、重启、离线恢复，原 daemon 校验恢复，VM 已退出，管理转发端口关闭，基盘和宿主网关保持不变。原始证据 /private/tmp/p65wrt.J3Ubd2/{exercise-p65-run1.log,close-run.log}。无 WAN、WS 或业务流量，不计物理路由器通过。P6 保持开放，下一步优先补真实身份切换和 iOS 端口归属。

### P6.5 iOS 端口交接补验与范围修订

iOS 宿主将 8096 监听与 tunnel.control、App 前后台事件关联，扩展退出前先关闭端口。修复版真机后台 61 秒、610/610 次 TCP 成功，定期刷新 HTTP 状态为 200。交接瞬间仍可能拒绝连接。详见 mynet_ios/README.md 及本机 /private/tmp/p65iosdiag2.XqRj1s。此前 305/560 是旧版结果。

业务验收仅限同租户内已授权账号和节点。平台禁止跨租户连接，此前提及的跨租户切换从验收计划和阻塞项中移除，保留租户隔离校验。尚缺第二个可安全切换的同租户账号或节点。

### P6.5 监听套接字交接

localapi.Server 提供通用的 ServeListener、ListenerFile 和 Drain，复用原有鉴权及 HTTP 中间件。默认 Start 仍由当前宿主监听。只有 iOS 宿主决定 App Group 通道、扩展优先级和前后台时机，不要求其他平台开启多进程服务。iPhone 同一 App 进程四轮启停，8 次归属变化，1,718 次 TCP 探测无拒绝，39 次独立状态请求全部通过。采样不能证明任意时刻零中断，详见 mynet_ios README。

### P6.5 冻结回归（2026-12-24）

本轮冻结运行代码为 Agent ead5ec9、iOS ca5be4f、Android 2d3c7f5、GNB 80c00fa6、OpenWrt 宿主 88372c2。仅主机测试补丁 c8deda2 将缺文件用例放入独立 MYNET_HOME，避免读取工作机 /opt/mynet；不改变生产代码。冻结后出现的工作区改动不在本次验收内。

本机证据根目录为 /private/tmp/p65-final.7cM8uN。source-state.txt、archive-sha256.txt 记录输入。agent-gates.log 保留首轮失败，agent-test-rerun.log 中 31 个包通过，无 cached。iOS 桥接层 ios-race.log 有 11 个顶层用例通过。该批复核不累加此前的测试数量。

| 平台 | 本轮可核实范围 | 证据与限制 |
|---|---|---|
| Android | arm64 真机临时目录中 embedded 测试 10/10，补全 testdata 后通过 | android-device-test-rerun.log、android-verify.log。新 APK 符合 16 KB 对齐要求，因签名不同未覆盖原包 |
| iOS | 真实签名包安装和启动，恢复 0.1.0(1)，无 PacketTunnel 残留 | ios-launch.log、ios-restored-version.log、ios-processes-after-restore.log。本次未启动 VPN，四轮交接为前批独立证据 |
| OpenWrt | 24.10.1 arm64 QEMU overlay 运行冻结 daemon，5 项隔离用例通过，procd 启停、重启、离线恢复后原程序校验一致 | openwrt/isolated.log、exercise.log、close.log、base-after-check.log。宿主路由记录一致、转发端口释放。无默认路由，gateway connected=false，未验 WAN 和物理路由器 |
| macOS | daemon 5/5 race；隔离 console 进程在 62357 响应 status 200，退出后端口释放 | mac-desktop-daemon.log、mac-daemon-isolated.log。排除 8096 上的既有进程，无在线切换结论 |
| Linux | 编译机隔离运行 daemon 5/5、embedded 10/10 | linux-windows-daemon-tests-build.log、linux-platform-test.log。未替换系统服务 |
| Windows | 测试机独立 daemon 用例有 4 个原始 PASS，现有服务仍 RUNNING | windows-Test*.log、windows-service-after.txt。TestBundleIdentityReloadDuringFetch 缺落盘记录，补证时 SSH 认证失败，不计通过 |

五项 daemon 断言为 TestSignerTransition、TestBundleSyncUpdatedThenUnchanged、TestBundleIdentityReloadDuringFetch、TestBundleRetryNeverForwardsValidatorToReplacement、TestProjectionRetryAfter304。隔离夹具不代表真实账号或节点切换。未确认同一租户第二个可安全切换的授权身份或节点；隔离 OpenWrt VM 没有已批准的在线通路。保留这两项及 Windows 缺证项，P6 未完全收口。后续仅补缺项；不操作跨租户连接，不覆盖签名不一致的 Android 包。

## P6.7 公共会话、控制面与配置恢复（首批）

- daemon 和 embedded 使用 mynetd/lifecycle.Session 管理一代节点任务。身份失效取消本代，外部所有者等待任务退出。连接断开只取消本次追平，后续连接仍可用。共用 30 秒心跳调度，daemon 保留启动即报，embedded 等待控制权并接受 VPN 事件唤醒。被动会话不启动心跳和 WS。
- mynetd/bundle.Projection 记录应用失败和取消。daemon 下载成功后若 WS 已断开，保留待应用标记，避免下次 304 漏掉投影。embedded 在共享目录锁内同步应用，失败后强制重新获取。禁止跨代沿用失败标记。
- 仍由宿主提供身份快照、控制权和具体执行器。daemon 保留命令回写、驱动与路由顺序，embedded 保留串行请求队列。下批优先收拢启动、重连和事件触发的配置调度，保留平台的执行方式。UTC 尾项独立。
- 本机 darwin/arm64 定向 race 共 12 项最终通过。首批 2 项夹具路径错误，修正工作目录后只补失败及未执行项。证据 /private/tmp/p67.i5xwA8Oz/INDEX.md。未验证六端安装包。

### P6.7 启动、重连与配置通知收拢

六端共用 lifecycle.Control。macOS、Windows、Linux、OpenWrt 经 daemon 在启动时拉取，首次 WS 追平等启动任务退出，启动失败仍可追平。启动中的两类配置通知合并补跑，命令与路由事件保留原处理。一次性探针不恢复驱动。Android、iOS 的主动会话在取得控制权并连上后才触发自动同步，被动会话只接受显式请求。两端保留各自网关地址校验和系统写锁。

移动桥将节点认领、配对码解析、密钥选项、确认返回和认领后按代次同步交给 embedded。密钥重建仍需明确选择。配置失败不再次消费认领码。宿主继续实现身份切换期间的文件协调、CLI 执行与原生回传。

本机 darwin/arm64 定向 race 9 项通过，其中 iOS TestControlHandoff 父子进程按一个场景统计。证据 /private/tmp/p67-freeze.ByqtkhWl/INDEX.md。只冻结源码，尚未构建六端更新包。UTC 独立跟踪。

## P6.8 六端公共主链收口（2026-12-24）

**结论**　主要业务链达到统一版本的源码冻结条件。六端共享业务内核，入口按用户意图区分。尚有少量界面流程与宿主适配代码，不能声称所有实现完全相同。本轮未发现需要先改 API、执行器或租户策略的架构阻塞。冻结只覆盖已提交源码。

| 范围 | 已解决 | 合理保留 | 待处理（非阻塞） |
|---|---|---|---|
| 六端 | shared/creds/login.go:14 统一登录响应、数字 ID、会话期限及 OAuth 租户约束。mynet/keys/session.go:10 校验节点绑定。mynetd/nodehttp/client.go:82 统一签名、网关切换、响应上限、时钟偏差单次重试。lifecycle/control.go:101 绑定 WS 与心跳生命周期 | 宿主注入凭证保存、控制权及系统事件。daemon 兼容历史节点元数据和同节点换钥，embedded 要求完整绑定 | daemon 连续 401 热加载仍独有，移动端通过身份变更重建会话。CLI 默认租户补查保留原语义 |
| macOS、Windows、Linux | mynetd/nodes/connect.go 统一 Prepare、Connect、Switch、Apply。GUI 快速部署经 POST /api/v1/wizard/bind-connect 在同一配置写锁下完成绑定、目标确认、激活和连接。node-status 按 expected_node_id 返回 target_running | Tauri 进程、系统权限、命令执行、驱动恢复及路由。新连接失败清理，切换时保留路由告警 | 分步向导仍按用户选择分开提交绑定、导入和接入。GUI 保留展示轮询和引导页选择，localapi 保留部分向导请求构造 |
| OpenWrt | 同一 daemon 和节点操作。LuCI 切换只走 config/active，缺租户交由 Agent 拒绝，禁止把 sessions.Focus 当成运行切换 | rpcd 映射、procd、安装、网络和系统目录 | 历史焦点 RPC 保留给旧调用方，不能作为激活依据 |
| Android、iOS | embedded/operations.go、gateway.go、bundles.go 统一命令分流、登录退出、认领预检、网关写入、节点清单及按代状态。请求直接返回本次投影版本，心跳成功不再清除配置错误 | VPN Service、PacketTunnel、JNI、应用组写锁和控制权交接。网关输入校验沿用平台约束 | 两桥仍有 CLI 输出捕获、代理文件适配。iOS 控制权跨进程时清单经本机 HTTP 获取 |

配置下载、校验和缓存共用 bundle.Cache。daemon 落盘与驱动投影分离，重连 304 可补投影。embedded 在容器锁内同步应用，失败后重新取包。控制面在线、目标本机运行、对端链路和 UTC 租约分别观测。API 保留业务资格与策略生成，执行器负责承载和策略执行，未改变 OpenGNB 或 UTC 依赖。

**更新约束**　新 GUI 依赖同期 Agent 的 bind-connect 和 target_running，须先更新 Agent 或配套切换。旧端缺接口时不回退到多次写入。P6.7 清单、候选摘要与升级回滚证据只作历史基线。P6.8 不沿用其包或版本结论。下一阶段从 P68_SOURCE_LOCK.json 对应的干净检出准备统一更新。移动签名覆盖、真机服务切换回滚、旧 Updater 首次自升级和历史验收仍独立跟踪。

**本机增量证据**　darwin/arm64，Go 定向 race 按顶层用例去重 38 项，GUI 最终 8 项，LuCI 静态断言 1 项。未跑全量、真机或安装包。各批只代表各自输入。

- /private/tmp/p68.xbns6dyl/INDEX.md 和 REVIEW.md 记录首批 15 项，原汇总未匹配包级 ok 后的空格，按原日志复核 6 包通过。
- /private/tmp/p68.gddctd5j/INDEX.md 记录连接与失败补偿 8 项，/private/tmp/p68.5myrz8s1/INDEX.md 记录目标状态 1 项和最终 GUI 8 项。
- /private/tmp/p68.su3_ivn4/INDEX.md 记录中继与换钥 7 项，含改动后增加时钟拒绝断言的同名投影用例。/private/tmp/p68.51bs5phn/INDEX.md 记录登录、身份及移动桥 7 项和 LuCI 1 项。
- /private/tmp/p68.v6rbuiev/INDEX.md 记录 B2 门禁修正后 4 项。旧目录迁移归宿主启动，状态与会话共用只读 readMode。

## P6.9 最终源码复核

按本地变更、上轮审验记录及真实调用链重建以下 12 项。仓内未找到独立编号原表，编号只用于本次追踪。各项已在冻结源码定位，运行验收另计。行号以 P69_SOURCE_LOCK.json 为准，默认相对 mynet_agent。

| 项 | 落实结果 | 主要证据 |
|---|---|---|
| 01 | CLI、LocalAPI 共用会话刷新，串行轮转，落盘前重新比对，退出或换账号即拒绝 | shared/creds/session.go:146，shared/creds/credential.go，mynetd/localapi/mcp_lifecycle.go |
| 02 | 名称缓存与重试间隔按目录、账号、租户隔离，拒收迟到结果 | mynetd/nodes/cloud.go:187、215 |
| 03 | daemon 和 embedded 共用节点 401 计数和身份重载条件 | cmd/mynetd/backclient.go:147，mynetd/embedded/node_client.go:108 |
| 04 | 同节点换钥重建会话，保留旧签名条件请求的重试限制，写请求不跨签名重放 | mynetd/embedded/runtime.go:257，cmd/mynetd/backclient.go:156，mynetd/nodehttp/auth_recovery.go:43 |
| 05 | 配置投影记录失败和恢复，状态区分配置与网关错误 | mynetd/bundle/projection.go:24，mynetd/nodes/status.go:31，mynetd/embedded/runtime.go:365 |
| 06 | 绑定、分离机器、导入旧密钥、接入由 Agent 顺序执行，私钥经 stdin | mynetd/localapi/wizard.go:136，mynetd/localapi/wizard_machine.go，mynetd/nodes/connect.go:396 |
| 07 | 自动创建并接入，已有节点返回选择，创建结果须确认目标 | mynetd/localapi/wizard.go:139，mynetd/localapi/wizard_machine.go |
| 08 | 激活与接入共用切换补偿，校验原身份、运行意图和路由恢复结果；旧焦点接口仅作 UI 选择 | mynetd/localapi/config_api.go:321，mynetd/nodes/connect.go:258、396，mynetd/localapi/server.go |
| 09 | 向导、节点页与极简页使用明确目标，确认 started，向导超时按目标查状态 | mynet_gui/src/services/local/deviceBinding.ts:52、62、75 及 src/pages/local/LocalOnboardingPage.vue |
| 10 | 两端共用网关初始化、CLI、代理投影和出口读取，宿主保留目录、VPN 和生命周期 | mynetd/embedded/mobile_bridge.go:28、78，mynet/plugin_proxy.go:402，shared/proxysync/sync.go:90，两端 agent_bridge/daemon.go |
| 11 | Android 编译支持与运行状态分离，保留 JNI 原状态码 | mynet_android/gnb_android/app/src/main/cpp/gnb_android_jni.c:669，java/club/mynet/gnb/MainActivity.kt:913 |
| 12 | LocalAPI 1.5.0 约束新 GUI，Updater 优先独立规划且校验已安装集合 | cmd/mynet-pack/main.go:190、225，mynet/upgrade/planner_v2.go:336 |

边界保持为 API 裁决业务资格，Agent 编排与管理状态，执行器应用配置，宿主提供原生能力与交互。移动端服务管理、iOS 独立 GNB 源与 OpenWrt 原生包机制继续保留。兼容接口随旧客户端退出再清理。源码复核没有发现新的架构阻塞。最终代理去重和版本更新晚于上轮测试，仍需按 P69_UPDATE_READY.md 核验。移动端签名覆盖、实机回滚、历史验收均未据此宣告通过。
