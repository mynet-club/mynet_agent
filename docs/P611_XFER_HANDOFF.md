# P6.11 Xfer Beta 小包发布执行提示词

请在用户授权发布后执行以下任务。目标是让已安装 P6.10 的用户通过原有检查更新入口获得好友文件传输，保持原 Desktop、Tray、Updater、GNB 和 UTC 不变。仅更新 mynet-agent 和 mynet-gui，禁止发布 stable、原生安装器、OpenWrt 和移动端。

## 输入和权限

- 本机工作区为 /Users/arthur/Devel/WorkSpaceAI/mynet-club。先读根及相关仓 AGENTS.md、mynet_ctl/docs/knowledge-base/AGENTS.md §1.10 和 mynet_agent/docs/P69_HANDOFF.md 的签名、构建及恢复约束。只在本机改源码与提交。只读回查 CTL Beta 在线签名索引、实际 P6.10 各仓提交和构建记录。候选 0.5.0-rc.19，已占用则顺延到全目标未占用 RC，全部变更索引 sequence 递增。
- 当前工作区 HEAD 分别为 mynet_agent a813d0e、mynet_gui da81501、mynet_api 270958f，混有未提交的 P6.10，不能当作线上冻结提交。用独立同级工作树以已部署 P6.10 为基线，只移植以下 Xfer 变更。不得清理或暂存用户工作树。确认实际基线，缺失时先报告。
- mynet_xfer 尚无首次提交。独立冻结 .gitignore、Cargo.toml、Cargo.lock、crates 和 fixtures，排除 target、运行数据、真实凭据。Agent 仅含 mynetd/localapi/xfer*.go、server.go 的 Xfer 字段、注册及关闭、scripts/build-xfer.sh、scripts/prepare-xfer-glibc231.sh、scripts/xfer-glibc231.sha256、scripts/xfer-linux-cc（保留可执行位）、scripts/check-xfer-linux.sh、scripts/package-v2.sh、cmd/mynet-pack/main.go 的 Xfer 变更。GUI 仅含 src/pages/social/FriendsPage.vue、src/components/social/FriendXferPanel.vue、src/services/xfer。API 包括 VPN 路由、XferController、XferTicketService、XferControllerTest、config/mynet.php 中 Xfer 配置。排除 mynet_desktop 的 Tauri Xfer 分支和任何无关工作。记录四仓完整 SHA、tree、构建版本和依赖来源。
- API 需先兼容上线 /api/v1/social/xfer 和 /api/v1/xfer，确认现有网关转发 social 路径及生产独立 Ed25519 签发配置。不输出任何凭据。服务端部署、签名、Beta 切换及测试设备操作以用户授权为限。未授权的外部动作停在对应边界。禁止改生产业务数据、向用户设备推送或安装。

## 构建和门禁

1. 本机执行定向测试。Rust 用 cargo test --workspace --locked。API 在 testing 和 SQLite 内存库运行 vendor/bin/phpunit app/Modules/VPN/tests/Feature/Api/XferControllerTest.php。GUI 运行 npm run test:unit、vue-tsc --noEmit、npm run build:embed。核对全量类型检查原有的两个 p66Utc 集成测试问题，按实际门禁处理，不得将失败标为通过。Agent 运行 go test ./mynet/upgrade ./cmd/mynet-pack ./gateway/relaypolicy。按脚本生成宿主 Rust 静态库后设置 CGO_LDFLAGS=-L<库目录>，运行 go test -race -tags mynet_xfer ./mynetd/localapi -run '^TestXfer' 及完整 LocalAPI、cmd/mynetd 测试。
2. 将已冻结干净源码及独立 Git 元数据用 rsync 单向同步到 root@192.168.100.20 的 /opt/mynet-club/artifacts/ 新建私有批次，保持同级仓布局。编译机只构建、测试、签名和打包，不编辑源码、不提交、不反向同步源码。编译机不可用则报告。192.168.0.5 是 Windows 测试机。
3. 导出 XFER_SOURCE 为该批次 mynet_xfer 绝对路径，XFER_COMMIT 为其 40 位完整提交。使用隔离 Rust 工具链并确认 aarch64-apple-darwin、x86_64-apple-darwin、x86_64-pc-windows-gnu、aarch64-unknown-linux-gnu、x86_64-unknown-linux-gnu。macOS 用 osxcross 与 13.0 部署目标，Windows 用 MinGW，Linux amd64、arm64 都按 glibc 2.31 基线动态链接系统库。Rust Xfer、SQLite 和传输核心静态集成到 mynetd，不分发额外 .so。纯 Go 的 mynet 和 Updater 保持原构建方式。不要复用测试产物。

   在编译机本批次 mynet_agent 目录执行以下准备，保留环境变量给后续构建进程。使用新建的批次目录，确认具备 GCC、aarch64-linux-gnu-gcc、dpkg-deb、readelf 和 sha256sum。默认下载锁定版本的 Debian 11 开发包，离线可先导出 XFER_DEB_CACHE 指向包含八个原始 deb 的绝对目录。每个包均须通过随源码冻结的 SHA256 校验。不得替换宿主机 glibc。

   ```sh
   set -eu
   export XFER_SYSROOT="$(pwd -P)/../glibc231-sysroots"
   export XFER_TARGET_DIR="$(pwd -P)/../xfer-cargo-target"
   sh scripts/prepare-xfer-glibc231.sh "$XFER_SYSROOT"
   test -x scripts/xfer-linux-cc
   ```

   scripts/package-v2.sh 按目标自动选择编译器并设置 XFER_LINUX_ARCH、CC、CGO 和外部链接。不要全局覆盖 XFER_CC，不要加 -extldflags=-static。自行复测时务必让 Rust C 依赖和 Go CGO 使用同一个 scripts/xfer-linux-cc 及对应架构 sysroot。

4. 按 mynet_desktop/scripts/package-release-v2.md 和 scripts/build-v2-platform-matrix.sh 的实际参数限定五目标及两组件。先生成唯一 GUI 包，内嵌和独立 GUI 使用同一提交同一 dist。通过 mynet_agent/scripts/package-v2.sh 调用 scripts/build-xfer.sh，确认 mynetd 含 embed,mynet_xfer 和 CGO，MANIFEST 的 sources.mynet_xfer 及 localapi.features 中 xfer 正确，保留原有系统服务文件，Agent 可执行文件仍仅 mynet 和 mynetd。按平台签名要求处理。用 package-release-v2.py 创建隔离 stage，保留其他组件与平台索引。禁用旧 release-small-beta.sh。
5. 用真实 P6.10 Desktop 和原 Updater 在授权隔离设备演练原入口升级、previous 回滚及身份保持。覆盖 macOS、Windows 双向实传、浏览器无 Tauri、旧 Agent 隐藏入口、签名和授权失败、撤回、过期、跨租户、暂停恢复、断线、重启、空文件、中文名、大文件、下载 SHA256。验证 Windows 旧 WebView 和 macOS 旧壳的下载保存。对最终 Linux 包解出的 mynetd 分别执行 `sh scripts/check-xfer-linux.sh "$binary" amd64` 或 `sh scripts/check-xfer-linux.sh "$binary" arm64`。要求正确的动态加载器、依赖 libc.so.6、最高 GLIBC 符号版本不超过 2.31、无 RPATH/RUNPATH、无 Xfer 或其他非白名单动态依赖。复核 go version -m 的标签和 CGO_ENABLED=1。Ubuntu 20.04 与 22.04 两版均须在两个架构上运行 mynetd --version 和同配置编译的 LocalAPI TestXfer 系列，保留运行方式与结果，禁止零用例通过。任一必需门禁未通过不得切换，明确缺失证据。
6. 保存原签名索引和恢复点，使用 mynet_desktop/scripts/publish-v2-10020.sh verify <远端stage绝对路径>。仅在发布授权、API 就绪、全部门禁通过且最新 sequence 复核一致后，对同一不可变 stage 执行同脚本 publish。先 Agent 后 GUI 或兼容联合事务。回读 CTL 签名索引，下载验证每个目标版本、摘要和升级规划。失败停扩散，用更高 sequence 的有效签名索引恢复兼容组合，先 GUI 后 Agent 或联合恢复。保留用户身份和已收文件，禁止覆盖旧包。
7. 仅回报实际版本与提交、五目标结果及包大小、API 状态、旧宿主升级和文件实传、阻塞、回滚及证据目录。不要贴长日志。


## 本轮开发验证记录

在 192.168.100.20 隔离目录使用 Debian 11 的 libc6、libc6-dev、linux-libc-dev、libgcc-10-dev 生成双架构 sysroot。以下为测试构建结果，正式候选需重验。

| 架构 | 最高 GLIBC 符号 | Ubuntu Base 20.04.5（2.31） | Ubuntu Base 22.04.5（2.35） |
|---|---|---|---|
| amd64 原生 | GLIBC_2.30 | 版本启动和 4 项测试通过 | 版本启动和 4 项测试通过 |
| arm64 QEMU 用户态 | GLIBC_2.30 | 版本启动和 4 项测试通过 | 版本启动和 4 项测试通过 |

两个架构均动态依赖 libc、libm、libpthread、libdl，amd64 还列出系统加载器。无独立 Xfer 动态库。两个旧全静态二进制及两个要求 GLIBC_2.34 的对照程序均被检查脚本拒绝。测试使用隔离 chroot 和回环 QUIC，未验证真实旧版 Desktop 升级、原生 arm64 硬件或跨设备传输。
