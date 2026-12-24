# UTC 四层调用链复核

本轮从入口一直跟到配置落盘、进程启停与状态回读。业务资格、用户意图、可执行配置与实际路径是四种不同的状态。客户端开关成功不能作为已经取得租约或流量走受管路径的证据。

## 层间契约

| 层 | 输入、决策与输出 | 本轮检查点 |
|---|---|---|
| mynet_api | 用当前租户和身份判断节点归属、资格、额度、注册与配对，生成拓扑 | mynet_api/app/Modules/Utc/Routes/api.php。创建用 pair-requests，撤销用 pair-requests/{id}/revoke。撤销需要请求 ID，不可把对端 transport ID 当成请求 ID |
| 公共 mynet_agent | 通过已认证会话请求 API，处理配对流程、配置代次、缓存、本地意图、配置投影及执行协调 | mynet/utc/provision、mynet/utc_embedded.go、mynetd/embedded、cmd/mynetd/utc_*.go。只消费 API 结果，不授予业务资格 |
| UTC Core、Ctrl、utcd、Relay、GNB | 策略、租约、承载和受管路径执行，提供运行状态 | 由 Agent 供给已校验的本地配置。保留 GNB 核心与扩展边界，不把开通和配对下放到驱动 |
| 平台宿主 | 生命周期、文件目录、权限、TUN 和 socket、原生桥接及 UI | Android agent_bridge/utc.go 负责请求解码、调用会话与响应编码；JNI 负责原生入口。iOS 8096 交接属于宿主适配，不能据此认定 iOS 已接入 UTC 数据面 |

## 三条容易混淆的路径

1. **Android 用户主动开通**。MynetUTCSettings → Runtime.WithSession → ActiveEmbeddedUTCContext → ApplySettings → Configure → provision.Client.Open。公共客户端复用或注册本机身份、设置本机加速开关、请求配对并读取 client-config。设备配置仅接受预期节点和目标对端。关闭走本机 SetEnabled(false) 与暂停标记，不替对端改开关。local_status 仍是本地只读查询。
2. **桌面后台增量同步**。bundle_changed 或 WS 重连 → refreshApproved → localapi.UTCClient 的两个 GET → Config / Acceleration → Topology.ApprovedAdditions → syncLocked → RenderV3ControlConfig / WriteConfigAtomic → 按本地开关重启 utcd。通知只触发重读。保留旧对端次序及 UDP 映射。仅新增已明确启用且本地未拒绝的对端。旧对端的 effective 行缺失不授权新增，也不自动删除旧对端。若旧对端被明确停用、拓扑不完整、重复、自指或本机身份不符，整次增量改写中止。该路径不负责撤销现有租约。
3. **本地对端意图**。PUT /api/v1/utc/pairs/{peer_id} → SetPairIntent → PairIntentStore。当前组合根未注入 PairSyncer，只记录本地意图和待同步状态。云端配对创建与撤销不是同一条路径。不能猜测请求 ID，也不能把本地 pending 显示成已授权。实际状态由 Pairs → BuildPairViews 汇总本地意图、GNB 投影和租约/桥接观测。

## 这次切割的范围

- 通用增量选择规则从桌面组合根提取到 provision。桌面只做状态与执行参数转换。移动端仍只接受单对端，不把自动增量策略套在显式开通上。
- 设置变更的账号、租户、节点匹配从 Android 桥接层移到 Agent。WithSession 只在原会话接纳任务；换代或停止时取消、等待并拒绝旧结果。HTTP、401 续期和配对退避使用会话上下文，另用 PinMode 检查文件被替换。已经到达服务端的操作不能靠本地取消撤回。
- 同一 daemon 串行处理多对端意图写入。开关、配置替换和运行时启停共享事务锁，发起网络请求不占用配置锁。这里的互斥只覆盖单 daemon，不能当作跨进程事务。

## 沿调用链发现的剩余边界

**优先级一，桌面 GUI 仍掌握业务流程。** mynet_gui/src/pages/local/LocalUtcPage.vue 的 applyPairIntent 通过 src/utils/utcPairAction.ts 先写本地意图，再调用 ensureEnrollment、getClientConfig、createPairApproval 或 listPairApprovals 和 revokePairApproval、setAcceleration，最后由页面决定同步配置还是关闭本地 UTC。这个流程跨越云端和本地两份状态。换节点期间再次读取页面当前节点，无法仅靠一次请求的成功证明多步操作仍属于原节点。OpenWrt 的 rpcd 只转发给本地 API，没有这段 UI 编排。两种宿主操作同名开关时，不能假定结果一致。

建议先在公共 Agent 增加显式的配对操作入口，绑定已验证会话和原节点，区分期望状态、云端受理、投影提交及运行状态。撤销必须使用 API 返回的匹配请求及版本。GUI 和 LuCI 在新入口可用时只提交操作并展示状态。保留原本地意图接口的离线语义，避免旧 GUI 调用一次却触发两次云写。此次未给只读通知客户端增加写权限。

**优先级二，多节点作用域。** 当前 endpoint.PairIntentPath 仍是单 home 下 conf/local/utc_pairs.json，以对端 ID 为键。单 daemon 的锁消除了并发读改写覆盖，但没有给历史记录增加本机节点归属。后续先核实存量映射和迁移策略，不能把不明归属的旧意图自动套到另一节点。手动配置同步也需在 Agent 侧绑定来源和代次，逐步替换由 UI 携带整份拓扑的方式。

**优先级三，运行与展示。** mynet/utc/endpoint/embedded.go 和 lease_sync.go 根据受管状态生成 GNB 所读的 utc.conf。mynet_gnb/mynet/utc/gnb_utc_service.c 轮询、校验并调用执行入口，经 gnb_utc_hub_exec.c 到 gnb_utc.c。公共 Agent 的协调只到合规配置、宿主启停和状态回读。策略、租约及实际承载仍在 UTC 与 GNB 扩展。下一步应统一对外状态口径，避免 UI 从已写配置推断正在转发。本轮没有修改 Core、Ctrl、Relay、utcd、GNB 或 API，没有新增数据面验证。

## API 互操作细节与独立跟踪

PairRequestController::index 返回 items。GUI 的 findApprovedPair 以 pair_id 对 approved 记录分组，再匹配双方 transport，提取记录 id 和 revision。撤销路径参数使用记录 id，提交 expected_revision。没有匹配记录时只报告本地意图已保存。本次只修正这一处反馈，不替原 GUI 自动发起新的授权请求。后续迁移还需处理并发版本冲突、配对完成但本地应用失败、过期 UI 操作及多对端保留。

P6.5 三项验收尾项继续以 [冻结回归](EMBEDDED_RUNTIME_P6.md) 为准，分别是同租户第二身份实切、OpenWrt 在线网关和 Windows 下载中换钥缺证。此次源代码复核和隔离测试不改变这些结论。

## 本轮验证记录

- 以 Agent df784d3、Android 2d3c7f5 加本轮源码差异为输入。/private/tmp/p65-boundary-final.8nBurS 的 index.txt 和分包原始日志记录了 5 组定向 race，89 个顶层用例通过。TestUTCBridgeLaravel 缺 MYNET_UTC_BRIDGE_API 与 MYNET_UTCD_CHECK_BINARY，跳过。/private/tmp/p65-guard.jkvYyV 记录 make guard。
- 首轮 /private/tmp/p65-boundary.O2m555 及复测 /private/tmp/p65-boundary-rerun.B8KYkY 保留失败。曾把设置事务的文件代次检查带入长期 worker，导致同身份续期误停；修复后 TestEmbeddedRuntimeScope 与设置 A→B→A 测试均通过。独立 DNS 恢复用例在未改动基线 /private/tmp/p65-baseline.GuRWLR/baseline-two.log 同样失败，未修改 DNS，不声称全仓通过。
- /private/tmp/p65-gui-rerun.bicRHb 记录两套 GUI 测试 24/24。/private/tmp/p65-android-build-src.Or2jjv 记录 Android arm64 c-shared 构建与 MynetUTCPrepareV2、MynetUTCSettings、MynetUTCTickV2、MynetUTCStopV2 四个导出符号。本轮没有安装到设备，也没有执行真实云端授权或撤销。

## P6.6 显式 UTC 操作

本节取代上文 P6.5 对桌面 GUI 配对编排的现状说明。专家模式和简洁模式的首次开通、配对、撤销与配置同步都通过本机 POST /api/v1/utc/actions。GUI 只提交用户选择，刷新本地状态，不再经页面转送证书、根引用、云端版本或拓扑。未升级的 Agent 需要先升级，不回退执行多步云写。已配置时的本地启停仍支持原本机接口。云端的租户管理、用量查询、手工 transport 登记不属于本机自助开通。

| operation | 输入（规范十进制字符串） | 公共 Agent 的行为 |
|---|---|---|
| enroll | node_id | 复用已就绪引用，或生成 CSR、验证云端签发材料并本地安装 |
| pair | node_id、peer_id | 保留本地意图，按需注册，开启本机加速，申请配对并检查 provisioned，然后读取并应用拓扑。对端必须自行启用 |
| revoke | node_id、peer_id | 记录断开意图，从已批准清单核对两端、记录 ID 和版本。撤销成功后重新读取拓扑。仅确认无剩余对端时停止本机服务 |
| sync | node_id | 按需注册，读取服务端配置，保留旧 UDP 映射并尊重本地关闭意图 |
| enable | node_id | 已配置时直接开启本机服务，否则先走 sync 再启用 |

云端受理与本地落地分别由 cloud 和 applied 表示。未命中撤销记录返回 not_found，不撤销、不声称成功、不停服务。云端已确认但本地失败时返回 UTC_PROJECTION_PENDING，刷新状态后重试同步。实际租约和承载仍从运行时读取。请求使用本机 HTTP 鉴权中间件与配置互斥，写操作客户端限定在当前在线节点和已登录租户，后台通知客户端仍只有两条只读路径。禁止从前端接收任意 URL、凭据或配置材料。

公共 provision.Client 复用 Android 的注册和本机启用、配对调用顺序。桌面通过 utcActionHost 适配多对端配置与进程，Android 仍保留单对端宿主投影。保留旧本地离线意图、同步和注册接口供已安装客户端使用。未改变 iOS 数据面、OpenWrt 控制界面或节点历史记录归属。P6.5 三项尾项仍独立跟踪。

P6.6 隔离回归证据在 /private/tmp/p66utc.L4ia0a。go-cmd-mynetd-final.log 和 go-provision-localapi.log 共 332 个顶层 PASS，跨仓桥接用例默认跳过。GUI 全套 479 项通过，类型检查与独立构建通过。API 内存库 18 项中 17 项通过、1 项对应同一跨仓联调入口。没有线上开通、授权或性能测试。测试阶段每配对额度仅由 API 配置，详见 mynet_api/app/Modules/Utc/PAIR_DEFAULTS.md。

P6.6 跨仓补验（Agent e925b99、API 99ab112、UTC c7551ce）。在 macOS 隔离环境单独运行 TestUTCBridgeLaravel，1 项通过，0 失败、0 跳过。Agent 生成 CSR，Laravel 内存库签发，Agent 安装后通过回环双向 TLS，单对端配置同步、候选地址与证书固定值顺序及 utcd --check 均通过。证据见 /tmp/p66-utc-bridge.oCHA5Z 的 freeze.txt、test.log 和 result.txt。该批从管理器入口验证，未经过 GUI 或 /api/v1/utc/actions，未验证线上配对。临时脚本未启用日志排他创建，未记录既有 share_paths.go 差异摘要，留作单次观测，不复用该脚本。
