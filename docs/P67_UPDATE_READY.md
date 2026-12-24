# P6.7 六端更新准备（2026-12-24）

状态为待验证。P67_UPDATE_PLAN.json 在 P67_SOURCE_LOCK.json 上仅覆盖 GNB、OpenWrt 和桌面构建脚本提交。按 commits 从干净检出构建，保留 GNB 导出提交的 Git 对象。排除本地传输等未提交工作。旧 release-lock.json 属于 rc.15，保留历史，实包完成后另建含摘要的新锁。

## 版本与兼容边界

拟用 Beta 0.5.0-rc.17 同步 Agent 和 GUI，UTC 客户端拟用 1.3.0-rc.17。均未占号。GNB 1.6.9.2 导出 f5cbfff，较冻结代码仅变动版本文件。历史 1.6.10 仅原有 11 个 build_id 走迁移规则。GUI 依赖 LocalAPI 1.x，Agent 依赖 GNB 协议 >=1.6.0 且 <2 及 p2_proxy，CLI 须带 UTC 客户端。受管 GUI 优先于内嵌资源，必须一起检查。

八个 Beta 索引验签通过，清单 observed 仅表示索引中已见版本。更新前重验有效期、序列、撤销列表和逐目标 bundle、制品签名及摘要，最早索引到期 2027-01-10T05:48:42Z。复用项仅可引用匹配目标的已签制品，矩阵生成的同版本新包不得覆盖。核对 API、CTL 已部署能力。所有目标均待实际构建、升级及回滚验证。

## 逐端放行条件

- macOS amd64/arm64、Windows amd64、Linux amd64/arm64 的矩阵计划与工具链已查。编译机 PATH 前置 /opt/osxcross/bin，Windows 同步校验过的 Wintun。核对 Tauri 当前 rc.16 与拟发安装包版本、签名和公证，GUI package.json 的 2.2.0 不作渠道版本。Mac 和 Windows 测试机先记录并核实 P6.6 临时服务路径，避免验证错进程。
- OpenWrt 已核对 23.05、24.10 的 ipk 和 25.12 的 apk，各含 x86_64、aarch64_generic。主矩阵传递 UTC 版本且缺 SDK 失败。原生包 Agent 基版 0.5.0，LuCI 2.2.0，按目标核对已装版本和递增 PKG_RELEASE，保留匹配固件、架构和依赖的前版包。
- Android 开发默认 1.6.9(2)，脚本按三段数计算版本码，预发布后缀无法保证递增。先查商店及已装最高码、原签名和覆盖安装能力。核对 JNI 实际链接的 GNB。
- iOS App 和 PacketTunnel 当前均 0.1.0(1)，同步提高构建号并核对原签名、描述文件、App Group 和 NE 权限。内置 OpenGNB e7ae0758 与 Android 的工作区来源不同，须确认补丁及能力等价，不能沿用桌面 GNB 版本结论。

## 升级与恢复

1. 先核对服务端兼容旧端，保存配置、身份、权限、服务路径、当前和 previous 代及已验证恢复包。首次安装无前代时单独准备恢复路径。保留带外管理。
2. 按端小范围升级，先检查 updater 最低要求，再暂存并校验完整组件组后切换。检查 launchd、SCM、systemd、procd 或移动 VPN 服务实际版本、原节点登录、配置同步和原连接恢复。任一失败停止扩大范围。
3. 受管端用 ExecutorV2.Rollback 恢复已验证前代并复核服务与连接。首装按备份恢复。渠道修正使用更高序列的签名索引。OpenWrt 原生安装通过备用管理通道恢复配套包和配置。移动端按原签名以更高构建号重出前版代码，禁止卸载清身份。保留受管历史。

本机证据见 /private/tmp/p67-prep.SXrGv0vV/INDEX.md。UTC 真机遗留独立跟踪。

## 候选实测增量（2026-12-24，优先于上方准备计划）

P67_UPDATE_PLAN.json 保留首轮输入。最终 Agent 和 Updater 使用 910ad833e16827d4ac16af698cdc95620b65667a，OpenWrt 原生 Agent、元包使用 d11f4bef789be646f35637d93afae5c306e237ad。其他组件及移动桥仍按原冻结清单。候选 SHA256 见 P67_CANDIDATE_SHA256SUMS。组件用隔离签名，禁止投放。编译机批次 /opt/mynet-club/p67build.ZZtPyARW，以摘要清单选包，首轮矩阵的 Agent、Updater、原生 Agent、元包及汇总文件作废。

- 修复事务执行器跳过历史 GNB 构建白名单的问题。Updater 升至 1.1.4。受影响旧端须先按原信任链升级执行器并确认新进程接管，再迁移 GNB。旧执行器首次自升级尚待验证。回滚参数为当前代 ID，目标为 previous。
- 5 个桌面和 Linux 目标、6 个 OpenWrt 目标均以真实旧 Beta 包及候选包运行离线 Apply 和 Rollback，恢复后代号和所有组件摘要一致。Linux 编译机执行 10 个目标，Mac arm64 另在本机执行，Windows amd64 在 192.168.0.5 执行。服务生命周期由测试替身提供。未覆盖在线规划、系统服务切换、原生包管理器和桌面壳安装。OpenWrt 原生 Agent 和元包 r261224135，GNB 和 LuCI 沿用本批首轮。
- Android 签名 arm64 APK 暂用 1.6.10-rc.17 (10610)，与 GNB 版本独立。ADB 无设备，尚需核对签名与实际版本码。iOS 仅在临时检出将 App 和扩展从 0.1.0 (1) 提到 (2)，本机签名验证通过。两端仍需可恢复旧包和覆盖验证。
- 本机证据 /private/tmp/p67build.ZZtPyARW/INDEX.md。未切换在用服务，未发布。四层架构仍需独立复核六端宿主边界。
