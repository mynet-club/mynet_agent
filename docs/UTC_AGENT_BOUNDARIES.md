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

**桌面业务入口。** 原 GUI 的 utcPairAction 和 utcEnrollment 编排已删除。旧本地意图写入与新 actions 的权限和行为不同，见下文 P6.6。后台通知客户端保持只读。

**优先级二，多节点作用域。** 当前 endpoint.PairIntentPath 仍是单 home 下 conf/local/utc_pairs.json，以对端 ID 为键。单 daemon 的锁消除了并发读改写覆盖，但没有给历史记录增加本机节点归属。后续先核实存量映射和迁移策略，不能把不明归属的旧意图自动套到另一节点。手动配置同步也需在 Agent 侧绑定来源和代次，逐步替换由 UI 携带整份拓扑的方式。

**优先级三，运行与展示。** mynet/utc/endpoint/embedded.go 和 lease_sync.go 根据受管状态生成 GNB 所读的 utc.conf。mynet_gnb/mynet/utc/gnb_utc_service.c 轮询、校验并调用执行入口，经 gnb_utc_hub_exec.c 到 gnb_utc.c。公共 Agent 的协调只到合规配置、宿主启停和状态回读。策略、租约及实际承载仍在 UTC 与 GNB 扩展。下一步应统一对外状态口径，避免 UI 从已写配置推断正在转发。本轮没有修改 Core、Ctrl、Relay、utcd、GNB 或 API，没有新增数据面验证。

## API 互操作细节与独立跟踪

PairRequestController::index 返回 items。公共 provision.Client.revoke 按 pair_id 分组核对双方 approved 记录，选择较高 revision 对应的请求 ID，提交 expected_revision。冲突返回失败，由用户刷新后重试。自助路径由 API 判定双方资格并生成批准记录，无独立的 GUI 人工审批步骤。撤销通知可由 outbox 异步补送，API 回执不能证明 Core 已收回租约。

P6.5 三项验收尾项继续以 [冻结回归](EMBEDDED_RUNTIME_P6.md) 为准，分别是同租户第二身份实切、OpenWrt 在线网关和 Windows 下载中换钥缺证。此次源代码复核和隔离测试不改变这些结论。

## 本轮验证记录

- 以 Agent df784d3、Android 2d3c7f5 加本轮源码差异为输入。/private/tmp/p65-boundary-final.8nBurS 的 index.txt 和分包原始日志记录了 5 组定向 race，89 个顶层用例通过。TestUTCBridgeLaravel 缺 MYNET_UTC_BRIDGE_API 与 MYNET_UTCD_CHECK_BINARY，跳过。/private/tmp/p65-guard.jkvYyV 记录 make guard。
- 首轮 /private/tmp/p65-boundary.O2m555 及复测 /private/tmp/p65-boundary-rerun.B8KYkY 保留失败。曾把设置事务的文件代次检查带入长期 worker，导致同身份续期误停；修复后 TestEmbeddedRuntimeScope 与设置 A→B→A 测试均通过。独立 DNS 恢复用例在未改动基线 /private/tmp/p65-baseline.GuRWLR/baseline-two.log 同样失败，未修改 DNS，不声称全仓通过。
- /private/tmp/p65-gui-rerun.bicRHb 记录两套 GUI 测试 24/24。/private/tmp/p65-android-build-src.Or2jjv 记录 Android arm64 c-shared 构建与 MynetUTCPrepareV2、MynetUTCSettings、MynetUTCTickV2、MynetUTCStopV2 四个导出符号。本轮没有安装到设备，也没有执行真实云端授权或撤销。

## P6.6 显式 UTC 操作

本节取代上文 P6.5 对桌面 GUI 配对编排的现状说明。专家模式和简洁模式的首次开通、配对、撤销与配置同步都通过本机 POST /api/v1/utc/actions。GUI 只提交用户选择，刷新本地状态，不再经页面转送证书、根引用、云端版本或拓扑。未升级的 Agent 需要先升级，不回退执行多步云写。两页开启都走 enable，关闭保留本机接口，旧客户端仍可使用本地开关。云端的租户管理、用量查询、手工 transport 登记不属于本机自助开通。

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

## P6.6 桌面业务复核

| 操作 | 调用链与权威状态 |
|---|---|
| 身份与开通 | LocalUtcPage / ExtremePage → localApi.utcAction → localapi.handleUTCActions（校验已有 HttpOnly 会话 Cookie 和请求携带的 Origin、互斥、75 秒上下文）→ utcManager.runAction → UTCActionClient → provision.Client.Execute。显式 enroll 或按需检查引用，客户端生成 CSR，Laravel client-enroll 签发，InstallEnrollBundle 安装。refs_ready 只反映引用文件就绪。 |
| 启用 | 已有可用配置也先绑定账号、租户和节点，再由 Execute 选择直接 Enable 或先注册、下载并应用。配置含本地关闭的对端时不得直接重启旧文件。SetEnabled 保存开关并启动或停止宿主管理的执行循环。 |
| 新增与批准 | onPairIntent → pair → 记录本地意图 → enableAndPair 只设置本机云开关 → PairRequestController::store 复用或新建批准配对 → PairProvisioning::ensure → client-config。未配置时也能选择首个对端。对端开关归对端。 |
| 同步与删除 | ClientConfigController::show 生成 approved 拓扑。Execute 校验节点和对端，utcActionHost.Apply 排除本地关闭项并保留既有 UDP 映射，syncLocked 原子写入，按本地意图重启。revoke 未命中不停止。确认撤销后在意图文件中按本机节点标注待投影，sync 不重放撤销。空列表还要复查本机无 approved 行才停机，成功后清除标记。普通空同步或缺失 peers 不允许停机。 |
| 回读 | getUtcStatus 读取开关、配置及受管子进程状态。getUtcPairs → BuildPairViews → classifyPairView 汇合意图、AD 投影、桥与租约。页面按 state=tcp 计数；pending、degraded、revoking 均不计入。确认数据面还需独立的受管路径流量观测。 |

额度属于 API 策略。新配对默认 100 Mbps、10^15 字节，显式额度优先，既有策略不因重试充值。client-config 下发拓扑，不携带额度。策略写入、Core 签发租约、Relay 限速与计量须分段取证，utcd --check 只证明配置可解析。

尚未统一的部分包括 Android Open 的单对端投影、桌面 Apply 的意图过滤与 UDP 映射、后台只增不删策略、旧本地接口。节点标记只约束撤销恢复，不迁移历史意图。云端确认与本地标记写入之间仍有崩溃窗口，同一节点的重复撤销会提示先同步。失败后应先同步。client-config 的 config_version 是格式版本，缺少可校验的拓扑代次与有效期，不能排除所有旧快照。running 的子进程口径见下文真实运行验收。

### 首批验收矩阵（同库补验前）

复用入口为 Agent 仓的 `bash scripts/test_p66_utc_actions.sh`。依赖相邻 GUI 的 Vitest、API 的 PHPUnit、Go 和 UTC 的 bin/macos/utcd，其他本机路径可指定 MYNET_UTCD_CHECK_BINARY。缺依赖或缺具名 PASS 均不算通过。执行证据冻结在 Agent d4dfa05、GUI 585acea 加工作区差异、API 99ab112、UTC c7551ce。d4dfa05 是并行的共享目录变更。

| 场景 | 证据等级与结果 | 仍缺 |
|---|---|---|
| 首次和重复开通、同步 | 隔离集成通过。Vitest 使用真实 localApi 和 Axios HTTP 适配器，GET 种 Cookie 后三次 POST。两次 enroll 只发一次 CSR，sync 得到一个对端。真实 Laravel 测试签发与生成配置，临时 HOME 落盘，utcd --check 通过。enabled 和 running 均为 false | 未挂载 Vue 或启动桌面外壳。会话 active 回调、Relay 和本机凭据为夹具，未穿透 runAction 的在线模式选择。Laravel 用 SQLite 内存库，配对由既有测试 recordCorePair 预置，sync 回读该次 PHP 输出 |
| 启用、重复点击、身份变化 | 模拟通过。已配置重复启用不访问云端，过期会话拒绝，互斥冲突拒绝，迟到配对应答不投影 | 未证明进程启动、请求中停止和完整重启、真实断网或云端 401 续期 |
| 配对、审批、多对端 | 模拟通过。只开启本节点，检查 provisioned，保留多对端 UDP 映射，排除本地关闭项 | GUI 发起真实 pair、重复配对、已有配对恢复、保留其他配对的单项撤销仍需同一隔离库贯通 |
| 最后一项撤销 | 隔离 HTTP + 模拟云。无 Cookie 401，有 Cookie 200，记录 ID 和版本由 Agent 选择，管理器 enabled 从 true 到 false 并持久化，重建管理器保持关闭。未命中不误停由单测覆盖 | 进程起始即未运行，未证明终止真实进程或回收租约 |
| 超时、迟到与恢复 | 模拟通过。撤销成功后下载超时，重复撤销被拦截，旧对端回流和仍有批准记录的空快照都被拒绝。再次 sync 完成停用且未重复云写。另有投影失败返回未应用的断言 | 普通配对写成功后应用失败再恢复、任意非空残缺或过期拓扑尚无完整证据 |
| 额度、租约和数据面 | 额度为 API 契约与独立回归，未在上述调用中实测默认、显式额度或消耗。真机及线上 BLOCKED | 缺少已确认可恢复的同租户双端业务环境和 Core、Relay 运行观测。无在线授权、限速、租约、计量或数据面结论 |

证据根目录 `/var/folders/fy/391zlg_x2kz6g59nj729sddm0000gn/T/`。p66actions.wo13gZXl/INDEX.md 为最终两项具名桥接，2 PASS、0 FAIL、0 SKIP。p66actions.wLy4SuQM/INDEX.md 为分段回归，其中 Go 原始日志按包为 11、5、5 个顶层 PASS（含一个无关用例，索引只列 13 个重点项），GUI 11 项、类型检查零错误，PHPUnit 合计 13 项跳过 1 项。该批未逐项列出 PHP 名称，不据此推断额度验收。早期撤销夹具初始即关闭，状态变化只采信最终批次。两批不累加。

### 同库配对和执行器补验

新入口 `bash scripts/test_p66_utc_pair_chain.sh` 只跑 TestP66GUIAxiosPairsThroughSingleLaravelProcess，依赖与上面的独立桥接入口一致。业务输入为 Agent 5d83790、GUI d1f9e6f、API 99ab112 加冻结差异，UTC c7551ce。GUI 夹具已提交 b72e6ff，API 夹具已提交 c3784f6。

**调用边界**。Vitest Node 运行真实 localApi.utcAction 和 Axios HTTP 适配器，经回环 ServeListener 的同源 Cookie 校验、UTCActionClient、provision.Client.Execute 和 utcActionHost 访问隔离 Laravel。测试适配器通过 STDIN / FD3 逐次转送请求，不缓存拓扑。一个 PHPUnit 进程持有同一个 SQLite 内存库与 Sanctum 测试身份。同租户自有三节点，B、C 的注册及开关由夹具准备，A 由首次 pair 按需提交 CSR，Laravel 用临时 CA 签发。每次配对经过 PairRequestController、资格判断、PairProvisioning、PairPolicyService 和数据库，未预置配对。GUI 未挂载 Vue，在线节点 active 回调和本机凭据为夹具，未经过实际网关，Core 管理传输与异步通知为模拟边界。

| 操作顺序 | 实际结果 |
|---|---|
| 1–3 配对 B、重复配对 B、同步 | 同一配对 ID，策略 revision=1，默认 100 Mbps、1,000,000 GB。每次投影 1 个对端 |
| 4–5 切换租户测试额度后配对 C、再次配对 B | C 使用显式 250 Mbps、2,000,000 GB。B 原额度与版本不变。四次配对合计两次模拟 Core 分配、两条真实策略。投影均为 2 个对端 |
| 6–7 撤销 B、重复撤销 B | 仅剩 C，UDP 绑定及目标保留。重复操作返回 not_found、applied=false。C 保持 1 个对端的投影 |
| 8 撤销 C | 两个配对均有 revision=2 的 revoked 记录。活动配置消失，refs 仍可用，重建管理器后仍停用且对端数为 0 |
| 执行器 | 6 次已应用的非空配置通过真实 utcd --check。撤销 B 后夹具直接以单 C 配置启动 utcd，独占临时回环端口观察到 TCP 连接，随后取消、等待退出并确认端口释放。该进程在最后一次撤销前已退出 |

**修复**。原先最后一个配对撤销只关闭开关，Status 仍解析旧 utcd.conf，重启或旧接口可能复用。现在仅在公共层确认空拓扑且无剩余批准记录后，宿主在同一把 bundleMu 下持久停用，核对当前配置与引用并原子移至同目录私有 .utc-retired-*/projection.conf。归档失败保留原件及待同步标记。手动暂停不归档，不清理历史或身份。每次归档独立留存，尚无自动回收策略。

**原始证据**。沿用上节证据根目录。p66actions.lZ1EMWWR 记录停用后仍有一个对端的失败。p66actions.DChe5Lo9 中受影响的旧撤销用例通过，模拟引用无法通过真实执行器检查。改用同库签发后 p66actions.675TAKrZ 验证同库操作，最终 p66actions.e48s8gA1/same-db-pair-chain.log 验证新增执行器观测。最终 Go 1 PASS、0 FAIL、0 SKIP，内嵌 Vitest 1 项、PHPUnit 1 项 37 个断言。输入、制品及恢复见同目录 inputs.json、artifact-sha256.json、after.json。两处临时 HOME 已删除。复核后仅收紧 runner 汇总判据，要求实际连接、八次状态及清理记录齐全，未重跑已通过的业务用例。

### 真实管理器、Core 和 Relay 隔离验收

本节更新上轮执行器结论。冻结输入为 Agent d401959、GUI b72e6ff、API c3784f6、UTC c7551ce 加索引中记录的工作区差异。GUI 夹具提交 ffb332f。未修改 API、UTC 业务代码或线上环境。

**进程状态修复**。原先创建监督循环即置 running=true，启动失败和重试间隙会误报。现在 endpoint.RunWithProcess 在 Start 成功后报告 PID，Wait 回收后清零。utcManager 用 endpointStop 判断是否已有监督循环，按 childPID 回读 running。重复 enable 不并发创建第二个监督循环。enabled 仍为持久意图。running 只证明进程已经创建且尚未回收，不能替代租约、桥或载荷证据。

**实际连接**。Vitest Node 通过两个独立回环会话调用真实 localApi.utcAction(enable) → ServeListener → UTCActionClient → provision.Execute → utcActionHost → utcManager → utcd。已配置启用不重新请求云端。独立控制路径为隔离 Laravel SQLite → CoreSyncController → mTLS → managed Core → 两个 Ctrl 和两个数据 Relay。两条路径在实际运行的 utcd 汇合。两个 Agent 分别使用独立 HOME、程序前缀、测试身份和 v3 配置。启动时就由管理器持有客户端，另一个辅助端由 UTC 测试框架启动。关闭使用 GUI putUtcAcceleration(false)，不改变云端配对。

| 隔离场景 | 原始断言与结果 |
|---|---|
| 同库业务及管理器 | 同一 Laravel 会话下的配对链新增两次 GUI enable 和本地关闭。同一 PID 联系临时回环监听器，关闭后退出。不可执行文件触发启动失败，监督重试时 running=false，允许停用。Go 2 PASS、0 FAIL、0 SKIP，内嵌 Vitest 1 项、PHPUnit 1 项 37 个断言。此组 Core 管理传输仍为模拟。 |
| GUI 冷启动双端 | 隔离租户 1，Core 发布 1001 和 1002。两个管理器的子进程 77408、77409 分别安装 1001 的 gen=1、window=1、side=0/1 材料。两端实际收取并比对各自唯一 UDP 载荷。两个 Ctrl 的数据帧为 0。 |
| 运行中撤销 | 隔离 Laravel withdraw 将四条审批行更新为 revoked、revision=2。两个 Relay 的 revoked 计数均从 0 到 2。原 PID 均存活，双向各发送 8 个新探针，1 秒内均收到 0 个。之后 GUI 关闭两端，PID 清零，两进程已回收。该断言覆盖撤销后的拒绝转发，不推断终端历史文件已被删除。 |
| 配对限速与选择性停流 | 独立 rate 变体在线将测试配对调至 1 Mbps，150 个唯一 900 字节载荷用时 0.741 秒，Relay pair_rate_limited=256。限速依据为受控突发、耗时下界和 Relay 背压计数，不能据此推算稳态吞吐。1002 字节额度归零后停流，1001 仍可双向通信。撤回剩余审批后 1001 也停流。 |
| 共享额度与用量 | 独立 budget 变体共享 12 Mbps，两个 Relay 各 6 Mbps。9 条用量记录中，1001 的 AB/BA 为 166132/165195 字节，1002 为 21662/20759 字节。方向合计 373748 字节，与 API summary 的 anchor 总数一致，uncertain_bytes 合计 0。含宽限与非计费流量，billable 为 75918 字节。覆盖 ACK 丢失重放、Core 重启、换期、Relay 故障恢复和额度耗尽。 |

**复用入口**。Agent 仓执行 `MYNET_P66_PAIR_VARIANT=gui python3 scripts/test_p66_utc_pair_budget_revoke.py`。选择 rate 或 budget 仅验证相应分支。需要相邻三个仓、UTC 的 bin/macos 制品、Go、Python、PHP/Composer 依赖、OpenSSL 和 GUI Vitest。脚本调用 UTC 的 test_multi_control_edge_rendezvous.py，在临时 SQLite 中登记本批四个回环节点，避免空库存同步撤掉测试节点。临时库预置同租户配对审批，未连接生产。原同库入口 `bash scripts/test_p66_utc_pair_chain.sh` 默认仅跑管理器和启动失败反例；需要独立调度与个人 Relay 分段时设置 MYNET_P66_RUNTIME_SEGMENTS=1。

**证据**。以下目录均位于上节证据根目录，以 INDEX.md、原始日志和 runtime-facts.json 为准。

- p66pair-runtime.fefgwny7 为双端运行及在线撤销，6/6 观测点，4/4 初始租约侧。p66pair-runtime.idm3vgf9 为限速撤销 5/5。p66pair-runtime.dad77x11 为计量 7/7，12 条不同代次的安装记录包含要求的 4 个初始侧。后两项在加入 GUI 模式前独立执行，未重复。故障注入与测试框架回收有非零进程退出码，未当作正常退出。
- p66actions.8wUTNPcq 保留夹具编译失败，独立 P8.19 调度 8 步和个人 Relay 5 步通过。p66actions-rerun.95iq2ajj 只补管理器组。旧聚合器误读同一 Go 日志的第二个测试，已按具名原始 PASS 和包级 ok 更正。汇总脚本调整后未重跑已通过的套件。
- p66pair-runtime.q231dazz 和 p66pair-runtime.cqsx2cg5 是已建链后替换客户端的失败记录，出现位置失效和材料获取失败。p66pair-runtime.2ehv2ew4 的冻结输入发生变化，不计验收。最终冷启动通过，未证明运行中接管成功。

**收口边界**。已验证真实管理器、租约两侧安装、双向数据、撤销停流、限速与计量。GUI 采用真实服务客户端，未挂载桌面外壳；active 回调和本机凭据为夹具。真实 UTC 场景用预置审批和策略快照撤销，未把 GUI 自助 pair/revoke 与真实 Core 分配接到同一用户会话。限速测试没有实测默认 100 Mbps 的稳态吞吐。后续优先贯通该自助链及运行中接管，不将隔离 UDP 探针扩展为 GNB 真机验收结论。P6.5 尾项保持独立。

## P6.6 同会话自助管理与运行中接管

GUI 的 Vitest 调用真实 localApi，经回环 Cookie、Origin 和 POST /api/v1/utc/actions 进入公共 Client.Execute。Agent 记录意图、查找审批修订、下载并投影配置，管理器负责启停。测试的本机凭据、活动账号回调及 Go 到 Laravel 的 JSONL 传输为夹具。Laravel 使用真实 Sanctum 会话、SQLite、资格检查和策略。管理面以 mTLS 调用 Core。Core 分配 ID，Relay 执行已应用的许可。GUI 不根据进程状态判断连通。

| 隔离场景 | 已核对结果 | 边界 |
| --- | --- | --- |
| 自助管理 | p66self-core.c4ta7cyd，Go、Vitest、PHPUnit 各 1 项通过，PHPUnit 50 断言。队头阻塞返回 UTC_SYNC_PENDING，调度投递后重试。A-B 重复请求保持 1646680006777269，A-C 为 6002375467048579。默认 100 Mbps 和 10^15 字节，显式 250 Mbps 和 2×10^15 字节。撤销后 Core 两对四侧 revision=2、state=0。 | 阻塞反例由 PHP 桥在首次请求内执行。enable 连接隔离监听器。未证明动态配对租约或流量。 |
| 双端接管 | p66pair-runtime.dsr3ao0_，外层退出 0，7/7 观测点，冻结与恢复一致。旧 PID 2601、2602 均退出 0；新管理器两侧重新安装 1001 gen=1 window=1，Core 与两端 START 匹配从 3 变为 11。双向实收，策略撤回后双向新探针均未送达，再由 GUI 停止。 | 使用预置审批和 Laravel 快照撤回。未计量动态 ID。zgrj83ju 冻结不一致，旧索引误报，已排除。 |
| 同库 managed 同步 | p66self-core.8kreu3jq 失败，首次访问时审批表尚不存在，观测不到两个动态 ID 的有效快照。进程、运行目录已回收。 | 不计通过。桌面外壳、真机和线上均未验证。 |

旧接管测试在单次收包超时后过早取消。新入口等待旧实例退出、双方材料安装及同一新 START，再有界验证双向载荷。Core 的 material_authorize 可因许可、有效期、APPLIED 摘要等检查返回 4。旧记录无法唯一定位该分支，本轮未复现永久材料失效，未改 UTC 的拒绝或校验语义。

在 Agent 仓分别使用 python3 scripts/test_p66_utc_self_pair_live_core.py 和 MYNET_P66_PAIR_VARIANT=takeover python3 scripts/test_p66_utc_pair_budget_revoke.py。证据根沿用上节，核对 INDEX.md、core-live-pair-state.json、runtime-facts.json 和具名日志。自助入口在验收后整理了临时密钥回收和诊断，未重跑。失败的共享库草稿不进入默认入口。

P6.6 尚未收口。下一步在临时库建表完成后才允许 CoreSync 访问，以真实动态 ID 的有效快照、managed_sync 写入的 pair_policy、Core 热加载、Relay APPLIED、两侧材料与双向数据作为逐级条件，最后由同一会话撤销并验证停流。P6.5 三项继续独立跟踪。

## P6.6 同库动态配对贯通（2026-12-24）

本节更新上一节的 managed 阻塞结论。运行入口为 Agent 仓的 `python3 -B scripts/test_p66_utc_self_pair_live_core.py --managed`。需要相邻 API、GUI、UTC 仓和上节的本机依赖。该模式只运行动态用例，旧多对端用例被 Vitest 筛掉。未传参数时沿用原管理面测试。

**根因和修复**。PHPUnit 的 Tests/TestCase 以独占锁优化单进程 SQLite，原脚本又在建表前放行 CoreSync。两个独立 PHP 进程因而无法在活动窗口可靠地共享数据库。新入口由 Go 排他创建私有空库，PHPUnit 建表后只为该测试重开 SQLite 连接，验证 normal 锁并开启 WAL。第二个连接只读核验四个测试 Edge、零审批，再启动 Core。CoreSync 通过回环 mTLS 校验实际客户端指纹，调用 Laravel 内部接口。启动模板中无关的测试 ID 不作断言依据。动态目标没有预置审批、许可或材料。

| 阶段 | 同一配对 3212758211527027 的实际证据 |
| --- | --- |
| GUI → 公共 Agent | Vitest 通过真实 localApi、Cookie、Origin 和回环 HTTP 请求 actions。Execute 完成 pair、enable、revoke。Agent 投影通过 utcd --check，管理器启动 PID 58973。 |
| Laravel → Core | 同一 Sanctum 用户及两个自有节点。Core 管理面 mTLS 分配 ID。快照 revision 8 为空，15 包含目标，17 仅列出撤销。有效策略为 100 Mbps、10^15 字节。 |
| 签发和安装 | managed_sync 写入 pair.policy，Core 发布 gen=1、window=1。两端分别安装 side 0、1，Core 与双方 START 均为 match=3，跨两个 Ctrl。初次请求在策略就绪前被拒绝，后续请求成功。 |
| Relay 与数据面 | Relay 1 应用代次 2→3，带宽日志 100 Mbps，两个方向均获准接入。两端各实收并校验 900 字节 UDP 载荷及来源地址。 |
| GUI 撤销 | API 完成撤销后，测试桥暂缓返回给 Agent。Relay 1 撤销计数 0→2，采样时 APPLIED 已到 5。原 PID 58973、58978 仍存活，双向各发 12 个新探针，均收 0。放行响应后管理器停机，投影为空。 |

**证据**。目录 `/var/folders/fy/391zlg_x2kz6g59nj729sddm0000gn/T/p66self-core.5y0u45vc/`。先看 INDEX.md 及 chain.jsonl，再对照 go-self-pair.log、core.log、peer.log、data1.log 和 api-http.log。Go 1、PHPUnit 1（23 断言）、Vitest 1 通过，旧用例 1 跳过，0 失败。外层退出 0，冻结前后一致，进程及临时运行目录已回收。3help5rc 缺少清理前的对端原始日志且少计筛掉的用例，ue8gp7tr 构建前变量错误，均不作最终验收依据。

**边界**。本次同库动态配对的隔离验收通过。GUI 未挂载桌面窗口，活动账号与本机凭据为测试夹具，Agent 到 Laravel 由 JSONL 桥进入真实路由。A 使用管理器及真实签发身份，B 由测试环境登记独立证书并直接启动 utcd。UDP 探针替代 GNB 负载。未测稳态吞吐、实际业务计费、真机或线上环境。未修改产品授权、材料校验或重试策略。后续优先做同租户真实桌面双端验收，不重复本节。P6.5 仍独立跟踪。

## P6.6 桌面真机准入检查（2026-12-24）

**BLOCKED**。同一网络区的 Mac 笔记本和和谐 Windows 均在线，GNB Dev 1.6.10。桌面 GUI 从极致版进入专家视图，查看本机 TCP 加速、云端准入和我的设备，结束后恢复极致版。Mac 现有一条其他对端的 TCP 桥，保持不动。Windows 不在云端已接入清单，本机 UTC 未配置、未启用、未运行。

- Mac 运行 mynetd 0.5.0-rc.16.24，Windows 运行 0.5.0-rc.16.21。两端回环 GET actions 均为 404，状态接口 200，不存在路径 404。已注册 actions 的版本应对 GET 返回 405。两个运行制品都含状态路由而缺少完整 actions 路由。Mac 实际服务的 localApi-B_Wp4Hxl.js 仍调用旧接口。仓库代码与实装版本不同。
- Mac 到 Windows 的组网 SSH 端口超时。改由 Windows 经 P2PNet 主动连接 Mac 组网地址的临时 TCP 监听，两端各收发 65,536 字节独立随机数据，双方 SHA-256 相符。仅证明普通 GNB 业务路径。临时监听关闭，两端进程与 UTC 状态不变。
- 未发起旧版配对、同步或撤销，未更改任何已安装组件。真机自助开通、签发、Relay 转发与撤销均未验。证据见 `/tmp/p66-desktop.vFJMqw2S/INDEX.md`。

下次从实装版本开始核对。两端需具备 Agent e925b99 和 GUI 585acea 对应能力，Windows 需完成合法 UTC 开通。仅撤销本次新建的配对。撤销后 GNB 可以回退原生 UDP，验收应核对目标配对的 Relay 计数、租约与 GNB 路径变化，不能以整机断网为成功条件。

### P6.6 真机双端测试安装（2026-12-24，业务 BLOCKED）

- 编译机从 Agent 07bcdc6、GUI 634155a 工作树构建嵌入 GUI 的 mynetd 测试版 0.5.0-rc.16.25-p66.07bcdc6。Mac、Windows 均已运行，保留原受管安装和身份，桌面壳、utcd 和 GNB 沿用实装版本。两端网关在线，组网地址保持。未演练回滚。
- GET actions 405 只证明路由存在。serveManagedGUI 优先加载受管版本，第一次切换仍返回旧页面。测试进程改用独立 MYNET_INSTALL_ROOT 后，两端实测入口 index-DeEfijpN.js、localApi-BwNZItsf.js 相同，后者含 /utc/actions。重开旧 WebView，操作前确认“申请配对”。服务重启后重新核对资源，Windows 临时环境项已恢复，Mac 原启动项未替换。
- 两端在线节点同租户，保存的账号相同。Windows 经本机浏览器会话机制请求 enroll 返回 409 UTC_SESSION_CHANGED。登录状态仍为 true，但刷新凭据已于 12 月 23 日过期。需原账号重新登录并保持节点。Mac 独立 utcd 仍持有原桥，未接管。两端 GUI 配对、云端受理、配置投影、托管执行器、租约、双向 Relay 业务和撤销停流均待验。保留其他配对。
- 私有证据与按端回滚命令见 /private/tmp/p66-device.oT1ax25h/INDEX.md。

### P6.6 同租户真机双端（2026-12-24）

Mac GUI 申请与撤销 → 本机 actions → 公共 Agent → Laravel 请求 30 → Core 配对 1067493801677578 → 双端管理器 utcd → Relay → GNB。Windows 原账号登录后通过本机 actions 注册和启用。修复新证书生效时差、Windows 空套接字等待、盘符路径和会话随机数。Mac 独立 utcd 交接时原桥短暂中断，管理器恢复原桥。

- 第 13 代双端 bridge_up=1。组网 TCP 双向各 65536 字节，交叉 SHA-256 一致。同一会话 udp_to_tcp 3→85，tcp_to_udp 9→84。
- GUI 断开后 approved rev1 → revoked rev2，双端 bridge_up=0，Windows Relay 数据连接消失，原桥仍在线。未核验服务端计量。Mac 残留租约仍显示有效，Windows 被撤销端空配置同步返回 409，需单独处理。真机主链已通，P6.6 仍有状态收敛缺口。
- 证据 /private/tmp/p66-live.MP416moN/INDEX.md。Windows 测试服务使用独立 live 目录，未发布。
