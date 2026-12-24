# MyNet P6.8 六端统一版本更新准备就绪说明（2026-12-24）

> 状态：**源码与版本元数据已冻结准备完成，未构建安装包、未签名、未发布、未操作设备或生产库。**
> 历史架构基线 `docs/P68_SOURCE_LOCK.json`（SHA256 `da2dab3141020215b49107a0a911cf8499a4109d3780eb2d56fbde55ee35fa33`）原样保留。
> 发行准备源码锁见 `docs/P68_RELEASE_SOURCE_LOCK.json`，完整计划见 `docs/P68_UPDATE_PLAN.json`。

## 一、六端版本矩阵与基线核对（Beta 渠道）

| 组件 / 端 | 当前线上 Beta / 源码 | P6.8 拟定版本 | 线上 sequence | 拟定最低 sequence | 来源提交（完整 SHA 见锁文件） | 备注 |
|---|---|---|---|---|---|---|
| `mynet-agent` | `0.5.0-rc.16.24` | `0.5.0-rc.17` | 23 | ≥24 | `mynet_agent@2a1acbd` | LocalAPI 升至 `1.4.0` |
| `mynet-gui` | `0.5.0-rc.16.25` | `0.5.0-rc.17` | 22 | ≥23 | `mynet_gui@7004faa` | 要求 `localapi >=1.4.0,<2.0.0`；`package.json` 仍保持 `2.2.0` |
| `mynet-desktop` | `0.5.0-rc.16.15` | `0.5.0-rc.17` | 3 | ≥4 | `mynet_desktop@c03aed2` (`p6.8-version-prep`) | 干净 worktree 提交，排除 `mynet_xfer` |
| `mynet-tray` | `0.5.0-rc.16.15` | `0.5.0-rc.17` | 3 | ≥4 | `mynet_agent@2a1acbd` | 维持 `localapi >=1.0.0,<2.0.0` |
| `mynet-updater` | `1.1.3` | `1.1.4` | 21 | ≥22 | `mynet_agent@2a1acbd` | `UpdaterVersionV2 = "1.1.4"`，`min_updater_version = "1.0.0"` |
| `gnb` | `1.6.9.1` | `1.6.9.2` | 21 | ≥22 | `mynet_gnb@90acd7a` / 导出 `f5cbfff` | `gnb_proto >=1.6.0,<2.0.0` + `p2_proxy` |
| `utc-client` | `1.3.0-rc.16.22` | `1.3.0-rc.17` | 21 | ≥22 | `mynet_utc@a9d1be4` (`VERSION=1.3.0`) | `utc_proto >=2.0.0,<3.0.0` |
| `luci-app-mynet` | `2.2.0` | `2.2.1` | 2 | ≥3 | `mynet_openwrt@2b632e5` | 维持 `localapi >=1.0.0,<2.0.0` |
| OpenWrt 原生包 | Agent `0.5.0` / LuCI `2.2.0` / r`261224135` | Agent `0.5.0` / LuCI & 元包 `2.2.1` / r`261224140` | — | — | `mynet_openwrt@2b632e5` | 23.05/24.10 `.ipk` + 25.12 `.apk` × x86_64/aarch64_generic |
| Android | 源码 `1.6.9 (2)` / 历史候选 `1.6.10-rc.17 (10610)` | `1.6.10-rc.17`（versionCode 拟 ≥`10611`） | — | — | `mynet_android@2f8314f` | `club.mynet.gnb`，待核对商店/设备最高 versionCode |
| iOS App & Extension | 源码 `0.1.0 (1)` / 历史候选 `0.1.0 (2)` | `0.1.0 (3)` | — | — | `mynet_ios@cbb2790` | `club.mynet.gnb` / `.tunnel`，`group.club.mynet.ios`，待核对最高构建号 |
| `mynet_api` / `mynet_ctl` | 冻结基线 | 不发布 | — | — | `270958f` / `8c23899` | 仅只读核对线上兼容性 |

线上索引核对证据：`/private/tmp/p68versions.2t4NDPkW/INDEX.md`，八个 Beta 索引均已验签通过，最早过期时间 `2027-01-10T05:48:42Z`。实际发布前仍须重新获取并验签。

## 二、兼容性与边界判断

1. **LocalAPI 1.4.0**：
   - `mynet_agent/cmd/mynet-pack/main.go` 已将 `mynet-agent` 提供的 `localapi` 能力升至 `1.4.0`，并将 `mynet-gui` 的最低依赖收紧至 `>=1.4.0,<2.0.0`（覆盖 `POST /api/v1/wizard/bind-connect`、`GET /api/v1/node-status?expected_node_id=...` 和 `target_running`）。
   - `mynet-desktop`、`mynet-tray`、`luci-app-mynet` 保持 `>=1.0.0,<2.0.0`，不无条件抬高无关组件依赖。
   - `PlanUpgradeV2`（`mynet_agent/mynet/upgrade/planner_v2.go`）已确认：老 GUI 兼容新 Agent；新 GUI 无法单独规划到 `localapi 1.3.0` 旧 Agent；联合请求在同一事务选择 `{mynet-agent, mynet-gui}`；无法联合时先升级 Agent。已在 `planner_v2_test.go` 新增 `TestP68LocalAPI140CompatibilityAndJointUpgrade`（待构建阶段执行 `go test` 验证）。
2. **Updater 1.1.4 引导**：
   - `UpdaterVersionV2` 保持 `1.1.4`，`cmd/mynet-pack/main.go` 中 `Install.MinUpdaterVersion` 保持 `"1.0.0"`，确保旧 Updater 可直接自升级到 `1.1.4`。
   - `planner_v2.go:276` 保证 `mynet-updater` 独立事务升级，不与组件混合提交。
3. **GNB 1.6.9.2 与历史 1.6.10 误标迁移**：
   - 正式导出引用锁定 `f5cbfff33a618a14ab3da7ab270768a4a808858f`（较 `90acd7a` 仅变更 `src/gnb_version.h` 和 `version`）。
   - `LegacyMisnamedGNB1610BuildIDs` 仍严格限定 11 个历史 build_id，未扩大白名单、未放宽防降级或全局比较语义。
4. **严格排除 `mynet_xfer`**：
   - `mynet_xfer`、`mynet_desktop` 主工作区 xfer Rust/Cargo/权限改动、`mynet_gui` xfer 页面/服务改动、`mynet_api` XferController/路由/配置改动均原样保留，未删除、未回滚、未提交。
   - `mynet_desktop` 通过独立 worktree 从冻结提交 `5842135` 切出分支 `p6.8-version-prep`（`c03aed2`）仅修改三个版本文件。
5. **Android / iOS 独立来源与对齐**：
   - Android `scripts/release_build.sh` 新增可选 `MYNET_ANDROID_VERSION_CODE` 环境变量覆盖及预发布警告，防止 `-rc.17` 仍沿用 `10610`。保留 `arm64-v8a`、16 KB 页对齐（`-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON`）与原签名要求。
   - iOS App 与 PacketTunnel 同步更新 `CFBundleVersion` 至 `3`；其内置 `third_party/opengnb` 独立于桌面/Android GNB，不套用 `1.6.9.2` 版本号。
6. **GUI 资源优先级**：
   - 受管 `mynet-gui` 优先于 Agent 内嵌 GUI，二者在构建阶段必须来自同一冻结提交 `mynet_gui@7004faa`。

## 三、构建与发布入口核对

- **静态检查已通过**：`verify-release-versions.sh --version v0.5.0-rc.17`、`gofmt -l`、`plutil -lint`、全部 10 个构建/发布脚本 `sh -n`/`bash -n`、`package-release-v2.py` AST 校验、矩阵 JSON 解析及 `--plan` 干跑。
- **核心矩阵入口**：
  - 全平台：`mynet_desktop/scripts/build-v2-platform-matrix.sh`（读取 `platform-matrix.json`）
  - OpenWrt 6 单元：`mynet_desktop/scripts/build-v2-openwrt-matrix.sh`（读取 `openwrt-matrix.json`，固定 `--pkg-release 261224140`，严禁 `--skip-missing-sdk`）
  - 单包打包：`mynet_agent/scripts/package-v2.sh`
  - OpenWrt 原生 SDK：`mynet_openwrt/scripts/tools/package_sdk.sh`
  - 移动端：`mynet_android/scripts/release_build.sh`、`mynet_ios/scripts/build_agent_ios.sh`、`mynet_ios/scripts/build_gnb_ios.sh`
  - **禁用**：`release-small-beta.sh` 不作为六端统一发布入口。
- **构建机规范**：
  - 固定 `root@192.168.100.20:/opt/mynet-club`，仅从本机冻结提交单向 `rsync`，严禁反向同步或在编译机改源码。
  - Windows 测试机 `192.168.0.5`，禁止改用 Mac 交叉编译 Windows。

## 四、升级顺序与回滚方案

1. **阶段 A（只读基线）**：核对线上 API/CTL 兼容新旧端，记录身份目录、服务路径、`current`/`previous` 代与带外管理入口。
2. **阶段 B（Updater 引导）**：先独立升级旧 `mynet-updater` 至 `1.1.4` 并确认新进程接管（特别是受历史 11 个 GNB 1.6.10 build_id 影响的目标）。
3. **阶段 C（核心组件）**：完整暂存、验签并事务化切换 `gnb 1.6.9.2`、`utc-client 1.3.0-rc.17`、`mynet-agent 0.5.0-rc.17`（LocalAPI `1.4.0`）。
4. **阶段 D（界面与宿主）**：确认 `localapi 1.4.0` 就绪后，升级受管 `mynet-gui 0.5.0-rc.17`（或原子联合升级 Agent+GUI）、`luci-app-mynet 2.2.1`、`mynet-desktop 0.5.0-rc.17`、`mynet-tray 0.5.0-rc.17`。
5. **阶段 E（独立原生渠道）**：Android、iOS 使用原签名覆盖安装；OpenWrt 原生包单独按系列/架构/包管理器（opkg/apk）升级，避免与受管组件混用导致版本倒退。
6. **阶段 F（验收与回滚）**：
   - 受管组件通过 `ExecutorV2.Rollback` 恢复 `previous` 代并核对代号、摘要和真实服务进程；
   - 旧 Updater 自升级失败保留独立恢复路径；
   - 新 GUI 回滚或 Agent 降级必须保持 `localapi` 依赖一致；
   - OpenWrt 保留同 SDK/架构/包管理器配套旧包、配置与身份，依靠带外管理恢复；
   - Android/iOS 保留原签名与可恢复旧构建，禁止卸载清除身份；
   - 渠道修正使用更高 `sequence` 的有效签名索引，不覆盖历史制品、不破坏防回退；
   - 任一目标出现身份、租户、授权或服务恢复风险立即停止扩大范围。

## 五、进入下一阶段（候选构建与验证）前的阻塞项

1. 本阶段禁止编译，因此 `TestP68LocalAPI140CompatibilityAndJointUpgrade` 等 Go/Python 单元回归须在构建阶段补跑确认。
2. Android 商店/已装设备最高 `versionCode` 与 iOS 最高构建号尚未在线核对（须确保高于现有最高值及 `10610`/`2`）。
3. OpenWrt 六个目标 SDK 与 Linux/Windows/osxcross 交叉工具链须在编译机 `192.168.100.20` 上确认就绪。
4. 旧 Updater 首次自升级到 `1.1.4` 须在真实目标上完成演练验证。
5. 线上 API/CTL 部署状态须只读复核；Beta 签名索引须在正式发布前重新获取并验签。
6. 构建 `mynet_desktop` 时须显式检出 `p6.8-version-prep`（`c03aed2`），勿使用含未提交 `mynet_xfer` 的主工作区。
