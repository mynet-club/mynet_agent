# 共享文件挂载整体优化计划（纯原生 SMB 闭环）

- **日期**：2026-12-24
- **范围**：`mynet_agent`（核心）、`mynet_api`、`mynet_gui`
- **技术边界**：聚焦原生 SMB 链路深度打磨，**本期不引入 WebDAV**（避免增加用户心智与 Windows WebClient 50MB/注册表坑）。所有数据面流量维持强约束仅走组网虚拟 IP（TCP 445 + `AllowedIPs` 白名单）。

---

## 1. 现状问题与根因索引

| # | 问题 | 代码定位 | 影响 |
| :--- | :--- | :--- | :--- |
| P1 | **占位用户名误导 & 凭据脱节** | `mynet_api/.../PeerSessionController.php` (`openShare`)、`mynet_gui/.../ExtremePage.vue` (`openPeerShareForDevice`) | 云端固定下发 `username: "mynetshare"` 且前端无凭据输入；Linux 拿空密码配 `mynetshare` 认证失败，Windows 匿名/隐式认证失败且无弹窗 |
| P2 | **Windows 符号链接普通用户无权限** | `mynet_agent/mynet/share_paths.go` (`mountPeerDirectory`)、`share_desktop_windows.go` | `prepareDesktopCommand` 切回普通桌面用户 Token 后，`New-Item -ItemType SymbolicLink` 在未开开发者模式的 Windows 上缺 `SeCreateSymbolicLinkPrivilege` 直接报错；重启后残留死链接 |
| P3 | **Windows 缺 445 探活与错误码映射** | `mynet_agent/mynet/share_paths.go`、`share_mount.go` | Windows 分支跳过 `checkSMBPort`，PowerShell 任何异常（认证拒绝、共享不存在、1219 多凭据冲突）全落入笼统的 `SHARE_MOUNT_FAILED` |
| P4 | **Linux `root` 守护进程桌面会话错位 + `smbd` 认证断层** | `mynet_agent/mynet/cmd_share.go` (`resolveShareDesktopUser`, `startPlatformSMB`, `runShareOpenCommand`) | `systemd` (`root`) 下 `UserHomeDir` 落到 `/root`，`xdg-open` 直接报 `SHARE_NO_DESKTOP_SESSION`；`smb-mynet.conf` 写 `valid users = mynetshare` 但从未创建系统/Samba 用户 |
| P5 | **缺少卸载与挂载态管理** | `mynet_agent/mynet/cmd_share.go`、`localapi/share_api.go`、`ExtremePage.vue` | 只有 `mount` 无 `unmount` / `mounts`，UI 无法感知已挂载态也不能一键推出 |
| P6 | **挂载目录按 VIP 唯一命名** | `mynet_agent/mynet/share_paths.go` | 固定 `MyNet/<vip>`，不含 `share_name`，对端改共享名或多共享直接撞 `SHARE_MOUNT_BUSY` |
| P7 | **超时偏紧 & CLI 密码传参隐患** | `mynet_agent/mynetd/commands/commands.go`、`localapi/share_api.go`、`share_paths.go` | `mountPeerDirectory` 48s / `ExecTimeoutFor` 60s 对 macOS 首次弹窗输密码偏紧；`--pass` 走命令行 `argv` 存在进程列表泄露风险 |

---

## 2. 统一契约与接口设计

### 2.1 挂载路径规范
- **POSIX（macOS / Linux CIFS）**：`<Documents>/MyNet/<vip>/<share_name>`
  - 兼容检测旧路径 `<Documents>/MyNet/<vip>`；`unmount` 时若 `<vip>` 父目录为空则顺带 `rmdir` 清理。
- **Windows**：不再建 `SymbolicLink`。通过 `New-SmbMapping -RemotePath \\<vip>\<share_name> -Persistent $false` 建立会话，直接用 `explorer \\<vip>\<share_name>` 打开 UNC，并在 `<Documents>\MyNet\` 下生成普通用户可写的快捷方式 `<vip>_<share_name>.lnk`（`unmount` 时一并清理）。
- **Linux 桌面 GVFS（优先路径）**：`gio mount smb://<vip>/<share_name>`，由 GVFS 管理真实挂载点，通过 `gio open` 打开。

### 2.2 CLI 子命令扩展（`mynet_agent/mynet`）
- `mynet share mount --vip <VIP> [--share <NAME>] [--user <USER>] [--creds-stdin]`
  - **废弃 `--pass` 命令行参数**（仅保留兼容警告或直接改由 `localapi` 通过 `stdin` 传 JSON `{"username":"...","password":"..."}`）。
  - 忽略占位用户名 `"mynetshare"`（若 `username == "mynetshare"` 且 `password == ""`，按未提供凭据处理）。
- `mynet share mounts`（新增）
  - 返回当前桌面用户在 `<Documents>/MyNet/`（及 Windows `Get-SmbMapping` / Linux `gio mount -l`）下由 MyNet 管理的活跃挂载列表：
    ```json
    {
      "mounts": [
        {
          "vip": "10.244.0.22",
          "share_name": "MyNetShare",
          "path": "/Users/alice/Documents/MyNet/10.244.0.22/MyNetShare",
          "url": "smb://10.244.0.22/MyNetShare",
          "backend": "netfs|smb_mapping|gio|cifs",
          "healthy": true
        }
      ]
    }
    ```
- `mynet share unmount --vip <VIP> [--share <NAME>]`（新增）
  - 幂等推出指定共享（未挂载时也返回 `{"unmounted": true, "was_mounted": false}`），并清理空目录或 `.lnk`。

### 2.3 Local API 扩展（`mynet_agent/mynetd/localapi/share_api.go`）
- `GET /api/v1/share/mounts` → 调 `mynet share mounts`，做 DTO 白名单校验。
- `POST /api/v1/share/unmount`（Body: `{ vip, share_name? }`）→ 调 `mynet share unmount`。
- `POST /api/v1/share/mount` → 将 `username`/`password` 经子进程 `stdin` JSON 传入（扩展 `Ops` 或提供专用带 stdin 的 `OpsWithInput`），禁止密码出现在 `argv`、日志及错误响应中。

### 2.4 新增与统一错误码
在现有错误码基础上补齐三端统一语义：
- `SHARE_AUTH_REQUIRED`：目标需要认证且当前未提供可用凭据（前端据此弹按需凭据输入框）。
- `SHARE_AUTH_DENIED`：凭据错误或 IP 未在对方白名单中（前端可重新弹出凭据框并附引导）。
- `SHARE_SESSION_CONFLICT`：Windows Win32 1219（同 VIP 已存在其他凭据会话）。
- `SHARE_UNMOUNT_BUSY`：有文件或终端占用挂载目录，无法推出。
- `SHARE_UNMOUNT_FAILED`：系统推出挂载失败。

### 2.5 超时预算对齐
- `mynet` (`mountPeerDirectory`)：`48s` → **`95s`**
- `mynetd` (`commands.ExecTimeoutFor` 针对 `["share", "mount", ...]`)：`60s` → **`110s`**
- `mynet_gui` (`localHttp.post('/share/mount')`)：`60s` → **`120s`**

### 2.6 云端信令微调（`mynet_api`）
- `POST /api/v1/peer-sessions/share/open`：
  - 新增 `auth_mode: "os_credentials"` 字段；`username` 返回空字符串 `""`（不再硬编码 `"mynetshare"`，向后兼容旧客户端字段存在性）。
- `node_shares` 与 `GET /api/v1/peer-sessions/share/available` / `PUT /api/v1/peer-sessions/share/status` / `PUT /api/v1/node/share-status`：
  - 可选补充 `writable` 布尔字段（默认 `false`），供前端在「共享给我的」卡片展示「只读 / 可读写」标签。

---

## 3. 分批执行计划（M1 ～ M4）

### M1：基础契约、安全传参、生命周期骨架与超时对齐（`mynet_agent` + `mynet_api`）
- **改动文件**：
  - `mynet_agent/mynetd/commands/commands.go`：`ExecTimeoutFor` 为 `share mount` 返回 `110s`。
  - `mynet_agent/cmd/mynetd/main.go` & `mynet_agent/mynetd/localapi/server.go`：提供支持 `stdin` 输入且对敏感参数脱敏的命令执行能力（`OpsWithInput` 或兼容扩展），避免影响现有 `Ops` 调用点。
  - `mynet_agent/mynetd/localapi/share_api.go`：
    - 注册 `GET /api/v1/share/mounts` 与 `POST /api/v1/share/unmount`；
    - 扩展 `validateShareDTO` 支持 `"mounts"` 与 `"unmount"`；
    - `handleShareMount` 改由 `stdin` JSON 传入 `username`/`password`，不再拼 `--pass`。
  - `mynet_agent/mynet/cmd_share.go`、`share_paths.go`、`share_mount.go`：
    - `cmdShare` 新增 `mounts`、`unmount` 子命令；
    - `cmdShareMount` 支持 `--creds-stdin`，自动过滤 `mynetshare` 占位符；
    - POSIX 挂载路径改为 `<Documents>/MyNet/<vip>/<share_name>`，兼容检查旧 `<vip>` 路径；`mountPeerDirectory` 超时改为 `95s`。
  - `mynet_api/app/Modules/VPN/Controllers/Api/V1/PeerSessionController.php`（及 `NodeShare` 迁移/模型）：
    - `openShare` 返回 `auth_mode: "os_credentials"`、`username: ""`；
    - `node_shares` 补充 `writable` 字段（可选，不破坏既有契约）。
- **验证要求**：
  - `cd /Users/arthur/Devel/WorkSpaceAI/mynet-club/mynet_agent && go test -count=1 ./mynet/... ./mynetd/localapi/... ./mynetd/commands/...`
  - `mynet_api` 对应 `PeerSessionApiTest` 全绿。

### M2：Windows 挂载/卸载专项闭环（`mynet_agent`）
- **改动文件**：
  - `mynet_agent/mynet/share_paths.go`、`share_mount.go`、`share_desktop_windows.go`、`share_mount_windows.go`（建议按平台拆分保持可读性）。
- **核心改动**：
  1. Windows 挂载前先执行 `checkSMBPort(ctx, vip)`（4s 探活）。
  2. PowerShell 脚本移除 `New-Item -ItemType SymbolicLink`，改为：
     - 检查 `Get-SmbMapping -RemotePath $unc`；若已有同 VIP 不同凭据冲突（Win32 1219），返回结构化 `SHARE_SESSION_CONFLICT`（或支持前端/重试清理旧映射）；
     - 建 `New-SmbMapping -RemotePath $unc -Persistent $false`（有凭据传 `UserName`/`Password`）；
     - 在 `<Documents>\MyNet\` 用 `WScript.Shell` 创建 `<vip>_<share_name>.lnk` 快捷方式（普通桌面用户 100% 有权创建，不依赖开发者模式）；
     - 捕获错误码并输出明确标记：`5/86/1326` → `SHARE_AUTH_REQUIRED`/`SHARE_AUTH_DENIED`，`53/67` → `SHARE_NOT_FOUND`，`1219` → `SHARE_SESSION_CONFLICT`。
  3. 挂载成功后以 `explorer \\<vip>\<share_name>` 打开 UNC。
  4. 实现 Windows `mounts`（读取 `Get-SmbMapping` 并过滤组网 VIP）与 `unmount`（`Remove-SmbMapping -Force` + 删除对应 `.lnk` 及清理遗留旧版死符号链接）。
- **验证要求**：
  - 单元测试覆盖 Windows 错误码映射、UNC/快捷方式路径清洗、DTO 解析。
  - Windows 真机验收：普通桌面账号（未开启开发者模式）+ `mynetd` 以 `SYSTEM` 服务运行，完整验证挂载、打开、刷新态查询、推出及无死链接残留。

### M3：macOS & Linux 挂载/卸载专项闭环（`mynet_agent`）
- **改动文件**：
  - `mynet_agent/mynet/share_mount.go`、`share_paths.go`、`cmd_share.go`（必要时按 `share_mount_darwin.go` / `share_mount_linux.go` 拆分）。
- **核心改动**：
  1. **macOS**：
     - `macMount` 支持双模式：未传凭据时保持 `AllowUI` 弹系统登录框（复用钥匙串）；传入显式凭据时通过安全方式传递给 `NetFSMountURLSync`（绝不写入 URL/argv/日志，通过 `osascript` 环境变量读入 `$.NSProcessInfo.processInfo.environment`）。
     - 实现 `mounts`（解析 `mount` 输出匹配 `<Documents>/MyNet/` 下 `smbfs`）与 `unmount`（`diskutil unmount`，失败回退 `umount`，成功后清理空挂载目录及空 `<vip>` 目录）。
     - `probeShareRuntime` 同时提示 PF/系统文件共享前置状态。
  2. **Linux**：
     - `resolveShareDesktopUser()` 补齐 `euid == 0` 时探测活跃桌面会话：优先 `loginctl list-sessions` 找 `active` + `x11/wayland` 会话的用户，其次回退 `SUDO_USER` / 非 root `/run/user/<uid>`；解析 `UID`、`GID`、`HomeDir`、`DISPLAY` / `WAYLAND_DISPLAY` / `DBUS_SESSION_BUS_ADDRESS`。
     - 挂载策略分级：
       - **优先 GVFS**：检测到桌面会话且 `gio` 可用时，切回桌面用户执行 `gio mount smb://<vip>/<share_name>`（凭据经 stdin 喂给 `gio`，无凭据则触发桌面凭据框或匿名），并用 `gio open` 打开。
       - **兜底 CIFS**：无桌面或无 `gio` 时用 `mount -t cifs`，附加 `uid=<uid>,gid=<gid>,nosuid,nodev,noexec`，无凭据走 `guest`，有凭据走 `username=<user>` + `PASSWD` 环境变量。
     - 实现 Linux `mounts` 与 `unmount`（`gio mount -u` / `umount` + 清理空目录）。
     - 修复 `startPlatformSMB` Linux 服务端 `smb-mynet.conf`：在 `bind interfaces only = yes` + `interfaces = <vip>/32` + `hosts allow = <AllowedIPs>` 已锁死来源 IP 的前提下，启用 `security = user` + `map to guest = Bad User` + 共享块 `guest ok = yes` + `force user = <desktop_user>`（替代不可用的 `valid users = mynetshare`），确保 Linux 作为共享端开箱即通。
- **验证要求**：
  - 单元测试覆盖 `loginctl` 输出解析、macOS/Linux `mounts` 解析、环境变量传参无泄露、`unmount` 幂等清理。
  - macOS & Linux 真机验收：验证 `mynetd` 以 `root` 运行时的挂载、打开、状态查询、推出及空目录清理。

### M4：前端三态交互与按需凭据弹窗（`mynet_gui`）
- **改动文件**：
  - `mynet_gui/src/services/peer/peerSessionService.ts`
  - `mynet_gui/src/pages/extreme/ExtremePage.vue`
  - `mynet_gui/src/services/peer/__tests__/peerSessionService.test.ts`
  - `mynet_gui/src/services/peer/__tests__/fixtures/share_contract_v1.json`（与 `mynet_agent/mynetd/localapi/testdata/share_contract_v1.json` 保持同步）
- **核心改动**：
  1. `peerSessionService` 新增 `listMountedPeerShares()`（`GET /share/mounts`）与 `unmountPeerShare(payload)`（`POST /share/unmount`），`mountPeerShare` 超时提升至 `120000ms`；不再默认传 `username: "mynetshare"`。
  2. `ExtremePage.vue`：
     - 加载「共享给我的」和好友共享列表时同步拉取 `/share/mounts`，按 `(vip, share_name)` 匹配已挂载项；
     - 操作按钮升级为三态：未挂载显示 **「挂载并打开」**；已挂载显示 **「打开」+「推出」**；
     - 挂载返回 `SHARE_AUTH_REQUIRED` / `SHARE_AUTH_DENIED` 时，弹出轻量的「输入共享凭据」对话框（用户名、密码，内存态不持久化），确认后携带凭据重调 `mountPeerShare`；
     - 挂载返回 `SHARE_SESSION_CONFLICT` 时给出明确提示（并支持先推出旧连接再重试）；
     - 共享条目展示「只读 / 可读写」标签（若云端已上报 `writable`）。
- **验证要求**：
  - `mynet_gui` 单元测试（Vitest）及类型检查全绿；
  - 端到端手测/自动化覆盖：首次挂载 → 认证弹窗重试 → 刷新页面保持「已挂载」态 → 一键推出恢复「挂载并打开」。

---

## 4. 风险控制与门禁

1. **安全红线不可退让**：
   - 严禁放宽 `bind_vip` 与 `AllowedIPs` 校验（fail-closed）；
   - 密码只允许走 `stdin` 或子进程单次环境变量，严禁出现在 `argv`、URL、`share.json` 或日志中；
   - 目录创建继续遵守防符号链接逃逸与非 root 建目录原则（`ensureShareDirForUser`）。
2. **向后兼容**：
   - 旧版 GUI 若仍传 `username: "mynetshare"` 无密码，新 `mynet` 必须静默忽略该占位符；
   - `share_contract_v1.json` 双仓夹具同步更新，确保旧 DTO 字段零破坏。
3. **发布与编译边界**：
   - 所有代码改动仅在本机 `/Users/arthur/Devel/WorkSpaceAI/mynet-club` 提交，跨平台构建遵循编译机只读单向流转规则。
