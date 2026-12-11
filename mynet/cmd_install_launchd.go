//go:build darwin

package mynet

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

// macOS 用 launchd 装系统服务（P3）。
//
// 与 Linux systemd 的对应关系：
//
//	systemd unit              launchd plist                    Label
//	/etc/systemd/system/…     /Library/LaunchDaemons/….plist   club.mynet.*
//	systemctl enable --now    launchctl bootstrap system / load
//	systemctl disable --now   launchctl bootout system
//	EnvironmentFile           EnvironmentVariables（写进 plist）
//
// ⚠️ 只装 mynetd 一个 LaunchDaemon。gnb **不进 launchd**，由 mynetd 的
// 生命周期（bundle_changed → service reload）拉起：
//
//  1. gnb 的 `--systemd`（保持前台）只在 __linux__ 编译
//     （gnb_argv.c:289-291 的 `#if defined(__linux__)`），darwin 上
//     `gnb --systemd` 直接 `unrecognized option`；
//  2. 而守卫 B1 禁止直改 mynet_gnb/src，不能把这个 flag 放开到全平台；
//  3. gnb 的 `daemon on` 自我 daemon 化后 launchd 看不见主进程，
//     KeepAlive 会反复拉起 → 实测 4 个 gnb 抢同一端口
//     （`bind: Address already in use`）。
//
// 所以 launchd 负责「mynetd 一直活着」，gnb 由 mynetd 用 daemon 化方式拉起
// —— 与 Linux 的 mynet_gnb.service 分工不同，这是 darwin 的现实约束。

// LaunchdLabel LaunchDaemon 的 Label。gnb 的那条只在卸载时清理
// （旧版装过），不再写入。LabelTray 与托盘自带 autostart 同名 ——
// 同一 gui 域里同名 Label 只会有一份生效，不会双托盘。
//
// ⚠️ 标识收敛在 shared/utils/service_names.go（与托盘共用 SSOT）：
// install 注册什么，托盘就启停什么（C1-S3：两侧各写各的字面量时，
// 托盘打的是 install 从不注册的 club.mynet.mynetd）。
const (
	LabelMynetd       = utils.LaunchdLabelMynetd
	LabelGNB          = utils.LaunchdLabelGNB
	LegacyLabelMynetd = utils.LegacyLaunchdLabelMynetd
	LegacyLabelGNB    = utils.LegacyLaunchdLabelGNB
	LabelTray         = utils.LaunchdLabelTray
)

// launchdPlistDir root 专属目录；launchAgentsDir 是全体登录用户的
// LaunchAgent 目录（launchd 在每次登录时自动加载，安装器代写=装完即有托盘）。
const (
	launchdPlistDir = "/Library/LaunchDaemons"
	launchAgentsDir = utils.LaunchAgentDirSystem
)

// launchdMynetdSpec mynetd LaunchDaemon 的 argv + env。
//
// ⚠️ launchd 定义一律**不得内嵌 gnb 的 conf 路径**（缺口⑦的 macOS 面）：
// gnb 不进 launchd（见文件头注释），conf 由 mynetd 运行时按 MYNET_HOME 算。
// 内嵌了就会在 setup 换身份后指错目录 —— 而 plist 侧没有归位
// （realignGnbUnitAfterSetup 只管 systemd 单元），坑会一直留着。
// TestLaunchdSpecsDoNotEmbedGnbConfPath 锁这条：要内嵌，先给 plist 归位。
func launchdMynetdSpec(home, gateways, binDir string) (argv []string, env map[string]string) {
	_ = gateways // 初始网关落 $MYNET_HOME/conf/gateways.json，不注入 plist 环境变量以免锁死 WebUI 修改
	env = map[string]string{
		"MYNET_HOME": home,
		"MYNET_BIN":  filepath.Join(binDir, "mynet"),
		// route/ifconfig 在 /sbin，launchd 的默认 PATH 不含它 ——
		// 与 apply/node-status 踩过的是同一个坑
		"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	// 8096 = 本机 API/WebUI 约定端口（AGENTS.md §1.5）；与 DefaultLocalAPI 一致
	argv = []string{filepath.Join(binDir, "mynetd"), "-listen", "127.0.0.1:8096"}
	return argv, env
}

// launchdTraySpec 托盘 LaunchAgent 的 argv + env（gui 域、非 root）。
// 同样不得内嵌 conf 路径（约定见 launchdMynetdSpec）。
func launchdTraySpec(home, binDir string) (argv []string, env map[string]string) {
	env = map[string]string{
		"MYNET_HOME": home,
		"PATH":       "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	argv = []string{filepath.Join(binDir, "mynet_tray")}
	return argv, env
}

// installLaunchd 写 plist 并 bootstrap。要求已 root。
func installLaunchd(home, gateways, binDir, gnbBin string, enable bool) error {
	if err := os.MkdirAll("/var/log/mynet", 0o755); err != nil {
		return err
	}
	// 迁移清理：移除历史 com.mynet.* plist，避免升级后出现双 daemon。
	for _, legacy := range []string{LegacyLabelGNB, LegacyLabelMynetd} {
		_, _ = launchctl("bootout", "system/"+legacy)
		p := filepath.Join(launchdPlistDir, legacy+".plist")
		if err := os.Remove(p); err == nil {
			fmt.Println("migrated (removed legacy)", p)
		}
	}
	argv, env := launchdMynetdSpec(home, gateways, binDir)
	if err := writeLaunchdPlist(LabelMynetd, launchdPlistDir, argv,
		env, "/var/log/mynet/mynetd.log", "/var/log/mynet/mynetd.err", true); err != nil {
		return err
	}
	fmt.Println("installed", filepath.Join(launchdPlistDir, LabelMynetd+".plist"))
	fmt.Println("  （gnb 不进 launchd：由 mynetd 生命周期拉起，原因见源码注释）")

	if enable {
		_, _ = launchctl("bootout", "system/"+LabelMynetd)
		if out, err := launchctl("bootstrap", "system", filepath.Join(launchdPlistDir, LabelMynetd+".plist")); err != nil {
			return fmt.Errorf("launchctl bootstrap mynetd: %v %s", err, out)
		}
		fmt.Println("bootstrapped: " + LabelMynetd)
	}
	_ = gnbBin
	return nil
}

// installTrayAgent 装 macOS 托盘（安装器形态的一部分：装完菜单栏就要有东西）。
//
// 托盘是 GUI 进程，归 LaunchAgent（gui 域）不归 LaunchDaemon：
//   - plist 写 /Library/LaunchAgents —— 全体用户登录时 launchd 自动加载；
//   - 当场生效要 `launchctl asuser <uid> bootstrap gui/<uid>`（root 装完
//     立刻拉给控制台用户，不用等下次登录）；
//   - KeepAlive=false：用户从菜单退出托盘就该是退出，launchd 复活是骚扰。
//
// mynet_tray 不在位（服务器/精简分发）静默跳过 —— 服务本身照装。
// enable=false 只写 plist 不 bootstrap（与 installLaunchd 对 mynetd 的分工一致）。
func installTrayAgent(home, binDir string, enable bool) error {
	tray := filepath.Join(binDir, "mynet_tray")
	if !fileExists(tray) {
		return nil
	}
	argv, env := launchdTraySpec(home, binDir)
	// gui 域以登录用户身份跑：/var/log/mynet 是 root 0755 写不进去，
	// 日志给 /dev/null（托盘状态以 WebUI/mynetd 为准，不靠这份日志）
	plist := filepath.Join(launchAgentsDir, LabelTray+".plist")
	if err := writeLaunchdPlist(LabelTray, launchAgentsDir, argv,
		env, "/dev/null", "/dev/null", false); err != nil {
		return err
	}
	fmt.Println("installed", plist)
	if !enable {
		fmt.Println("  （--no-enable：plist 已就位，未 bootstrap）")
		return nil
	}
	uid := consoleUserUID()
	if uid == "" {
		fmt.Println("  （无 GUI 登录会话：plist 已就位，下次登录自动拉起托盘）")
		return nil
	}
	// disabled override 压过 plist：job 一旦被 disable 过（历史卸载、手工
	// bootout 都会留下这条记录），bootstrap 恒返回「5: Input/output error」，
	// 而且 launchd 不会自愈。先清掉再装，否则装完菜单栏永远是空的 ——
	// 这个形态在本机实测过：plist 就位、二进制就位、日志只有一行 ⚠。
	if out, err := launchctl("asuser", uid, "launchctl", "enable", "gui/"+uid+"/"+LabelTray); err != nil {
		fmt.Printf("⚠ 托盘 enable 失败（继续尝试 bootstrap）: %v %s\n", err, strings.TrimSpace(out))
	}
	_, _ = launchctl("asuser", uid, "launchctl", "bootout", "gui/"+uid+"/"+LabelTray)
	if out, err := launchctl("asuser", uid, "launchctl", "bootstrap", "gui/"+uid, plist); err != nil {
		// pkg 的 postinstall 跑在 package_script_service 域，asuser 换了 uid 也
		// 进不去 gui 域的 bootstrap 上下文（恒 "5: Input/output error"）。这是
		// 平台限制，不是配置错 —— 从用户自己的终端跑 `mynet install` 就能成功。
		// plist 落在 /Library/LaunchAgents，下次登录 launchd 自动加载，所以不致命。
		fmt.Printf("⚠ 托盘未立即拉起（安装器上下文进不了 gui 域）: %v %s\n", err, strings.TrimSpace(out))
		fmt.Printf("  plist 已就位（%s）：下次登录自动出现；现在要用就从启动台打开 MyNet。\n", plist)
	} else {
		fmt.Println("tray bootstrapped: gui/" + uid + "/" + LabelTray)
	}
	return nil
}

// consoleUserUID 当前 GUI 登录用户的 uid；无人登录（或登录的是 root）返回 ""。
// `stat -f%Su /dev/console` 是判定控制台用户的标准姿势（$USER/SUDO_USER 都不可信）。
func consoleUserUID() string {
	out, err := exec.Command("stat", "-f%Su", "/dev/console").Output()
	if err != nil {
		return ""
	}
	name := strings.TrimSpace(string(out))
	if name == "" || name == "root" {
		return ""
	}
	u, err := exec.Command("id", "-u", name).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(u))
}

// uninstallLaunchd bootout 并删 plist。**不动** home 下的节点身份与数据。
func uninstallLaunchd(keepBin bool, home string) error {
	for _, label := range []string{LabelGNB, LabelMynetd, LegacyLabelGNB, LegacyLabelMynetd} {
		_, _ = launchctl("bootout", "system/"+label)
		p := filepath.Join(launchdPlistDir, label+".plist")
		if err := os.Remove(p); err == nil {
			fmt.Println("removed", p)
		}
	}
	// 托盘在 gui 域：先按控制台用户 bootout 再删 plist；
	// 其它用户的 gui 域不用管 —— plist 没了，下次登录自然不加载。
	if uid := consoleUserUID(); uid != "" {
		_, _ = launchctl("asuser", uid, "launchctl", "bootout", "gui/"+uid+"/"+LabelTray)
	}
	p := filepath.Join(launchAgentsDir, LabelTray+".plist")
	if err := os.Remove(p); err == nil {
		fmt.Println("removed", p)
	}
	_ = keepBin
	_ = home
	return nil
}

// writeLaunchdPlist 写一份 plist（LaunchDaemon 与 LaunchAgent 共用模板）。
// 路径写进 ProgramArguments（绝对路径，不靠 PATH —— launchd 的 PATH 是残的）。
// keepAlive=false 用于交互式进程（托盘）：RunAtLoad 拉一次，用户退出就是退出。
func writeLaunchdPlist(label, dir string, argv []string, env map[string]string, stdout, stderr string, keepAlive bool) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	ka := "<false/>"
	if keepAlive {
		ka = "<true/>"
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>` + xmlEsc(label) + `</string>
  <key>ProgramArguments</key>
  <array>
`)
	for _, a := range argv {
		b.WriteString("    <string>" + xmlEsc(a) + "</string>\n")
	}
	b.WriteString(`  </array>
  <key>EnvironmentVariables</key>
  <dict>
`)
	// 稳定顺序，便于 diff
	for _, k := range []string{"MYNET_HOME", "MYNET_GATEWAYS", "MYNET_BIN", "PATH"} {
		if v, ok := env[k]; ok {
			b.WriteString("    <key>" + xmlEsc(k) + "</key>\n")
			b.WriteString("    <string>" + xmlEsc(v) + "</string>\n")
		}
	}
	b.WriteString(`  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  ` + ka + `
  <key>StandardOutPath</key>
  <string>` + xmlEsc(stdout) + `</string>
  <key>StandardErrorPath</key>
  <string>` + xmlEsc(stderr) + `</string>
</dict>
</plist>
`)
	return os.WriteFile(filepath.Join(dir, label+".plist"), []byte(b.String()), 0o644)
}

func launchctl(args ...string) (string, error) {
	out, err := exec.Command("launchctl", args...).CombinedOutput()
	return string(out), err
}

// xmlEsc plist 是 XML，路径/URL 里的 & < > 必须转义，
// 否则 launchctl 读到一半就拒绝。
func xmlEsc(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

// platformInstall 是 `mynet install` 的 darwin 入口（cmd_install.go 调用）。
func platformInstall(prefix, home, gateways, gnbBin string, enable, dry bool) int {
	return installDarwin(prefix, home, gateways, gnbBin, enable, dry)
}

func platformDescriptor() PlatformDescriptor {
	return PlatformDescriptor{
		Platform:     "darwin",
		PkgManager:   "pkg",
		ServiceMgr:   "launchd",
		Capabilities: []string{"service.launchd", "tray", "apply.osroute"},
	}
}

// platformUninstall 是 `mynet uninstall` 的 darwin 入口。
func platformUninstall(home string, keepBin, dry bool) int {
	printInstallActionsHeader("", dry)
	fmt.Println("  launchctl bootout system/club.mynet.{mynetd,gnb}（含历史 com.mynet.* 清理）")
	fmt.Printf("  删 %s/%s.plist\n", launchdPlistDir, LabelMynetd)
	fmt.Println("  launchctl asuser <控制台uid> bootout gui/<uid>/" + LabelTray)
	fmt.Printf("  删 %s/%s.plist（托盘）\n", launchAgentsDir, LabelTray)
	if !keepBin {
		fmt.Printf("  删 %s/bin/{mynet,mynetd}\n", home)
	}
	fmt.Printf("  **保留** %s/{conf,var}（节点身份与密钥，卸载不替你丢业务数据）\n", home)
	if dry {
		fmt.Println("\n--dry-run：以上都没有执行")
		return 0
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "uninstall 需要 root。请 sudo mynet uninstall …")
		return 1
	}
	if err := uninstallLaunchd(keepBin, home); err != nil {
		fmt.Fprintf(os.Stderr, "⚠️ uninstall launchd: %v（继续删文件）\n", err)
	}
	removeOwnBinaries(home, keepBin)
	uninstallTail(home)
	return 0
}

// installDarwin macOS 服务装配（launchd）。原 cmd_install.go 的 darwin 分支。
// 无内嵌单元：launchd plist 由 writeLaunchdPlist 现场生成（systemd/procd 模板不参与）。
func installDarwin(prefix, home, gateways, gnbBin string, enable, dry bool) int {
	binDir := filepath.Join(prefix, "bin")

	printInstallActionsHeader("服务安装", dry)
	fmt.Printf("  写 %s/%s.plist  (MYNET_HOME=%s, MYNET_BIN=%s/mynet)\n",
		launchdPlistDir, LabelMynetd, home, binDir)
	fmt.Println("  （gnb 不进 launchd：darwin 的 gnb 无 --systemd，由 mynetd 拉起）")
	fmt.Printf("  检查二进制已在位（安装包负责）: %s/{mynet,mynetd}\n", binDir)
	fmt.Printf("  置备 gnb 四件套到标准位 %s/bin（源: 旧 home 树/包内位 → /usr/local/bin → --gnb-bin 同目录）\n", prefix)
	fmt.Printf("  建 %s/{conf,var}，写 %s/conf/gateways.json  (%s)\n", home, home, gateways)
	if enable {
		fmt.Println("  launchctl bootstrap system（club.mynet.mynetd；gnb 由 mynetd 拉起）")
		fmt.Printf("  写 %s/%s.plist 并 bootstrap 到控制台用户 gui 域（托盘；mynet_tray 不在位则跳过）\n",
			launchAgentsDir, LabelTray)
	}
	if dry {
		fmt.Println("\n--dry-run：以上都没有执行")
		return 0
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "install 需要 root：要写服务单元与 /etc/mynet。请 sudo mynet install …")
		fmt.Fprintln(os.Stderr, "  （TUN / 路由表 / 系统服务都属于系统层，桌面托盘本身不需要 root）")
		return 1
	}

	// 端口闸门：8096 被别人占着就不装；是旧版 MyNet 就走升级（保 conf）
	if err := mustAcceptPort(DefaultLocalAPI); err != nil {
		fmt.Fprintln(os.Stderr, "✗", err)
		return 1
	}

	mynetPath := filepath.Join(binDir, "mynet")
	mynetdPath := filepath.Join(binDir, "mynetd")
	for _, bin := range []string{mynetPath, mynetdPath} {
		if !fileExists(bin) {
			fmt.Fprintf(os.Stderr, "✗ 缺二进制 %s\n", bin)
			fmt.Fprintln(os.Stderr, "  文件落地归安装包（deb/rpm/pkg/MSI/dist），mynet install 只装服务")
			return 1
		}
	}

	for _, w := range clearDownloadMarks([]string{mynetPath, mynetdPath}) {
		fmt.Fprintln(os.Stderr, "⚠", w)
	}

	// 1) 先停服务（改单元时旧进程不能占着文件；同时停历史 com.mynet.* 防双 daemon）
	for _, label := range []string{LabelMynetd, LabelGNB, LegacyLabelMynetd, LegacyLabelGNB} {
		_, _ = launchctl("bootout", "system/"+label)
	}

	// 2) MYNET_HOME 目录 + 初始网关落 conf/gateways.json（不写进 plist 环境变量）
	for _, sub := range []string{"conf", "var"} {
		if err := os.MkdirAll(filepath.Join(home, sub), 0o700); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if err := writeGatewaysFile(home, gateways); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println("installed", filepath.Join(home, "conf", "gateways.json"))

	runInstallDetector(binDir, home)
	provisionProxyIfStamped(home)
	provisionDriverAndReport(prefix, home, gnbBin)

	// launchd：plist 自带 EnvironmentVariables，不需要单独的 env 文件
	if err := installLaunchd(home, gateways, binDir, gnbBin, enable); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// 托盘（macOS = 安装器形态，GUI 装机装完菜单栏必须有图标）
	if err := installTrayAgent(home, binDir, enable); err != nil {
		fmt.Fprintf(os.Stderr, "⚠ 托盘 LaunchAgent 安装失败（不影响服务）: %v\n", err)
	}

	warnGnbMissing(gnbBin, "mynet_gnb.service 会起不来。请把 gnb 装到该路径，或用 --gnb-bin 指定后重装。")
	printInstallNextSteps(binDir, true)
	return 0
}
