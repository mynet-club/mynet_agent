package mynet

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func browserAuthorization() int {
	secret := strings.TrimSpace(os.Getenv("MYNET_UPGRADE_OPERATOR_TOKEN"))
	if len(secret) < 32 {
		data, err := os.ReadFile(filepath.Join(utils.VarDirPath(), "upgrade-operator.token"))
		if err != nil {
			fmt.Fprintln(os.Stderr, "请以管理员身份在运行 MyNet 的设备上授权")
			return 1
		}
		secret = strings.TrimSpace(string(data))
	}
	grant := upgradeprotocol.BrowserGrant(secret, time.Now())
	if grant == "" {
		fmt.Fprintln(os.Stderr, "本机升级授权未配置")
		return 1
	}
	fmt.Println("仅限本机更新中心，10 分钟内有效，请勿转发：", grant)
	return 0
}

func interactiveUpdate(args []string) int {
	pkg := args[0]
	switch pkg {
	case "authorize":
		if len(args) == 1 {
			return browserAuthorization()
		}
		return 2
	case "agent":
		pkg = "mynet-agent"
	case "gui":
		pkg = "mynet-gui"
	case "utc":
		pkg = "utc-client"
	case "updater":
		pkg = "mynet-updater"
	case "all":
		pkg = ""
	default:
		if !upgrade.LogicalPackagesV2[pkg] {
			fmt.Fprintln(os.Stderr, "用法: mynet update gnb|agent|gui|utc-client|updater|all [--channel beta]")
			return 2
		}
	}
	req := upgrade.PlanRequestV2{Package: pkg}
	if len(args) == 3 && args[1] == "--channel" {
		req.Channel = args[2]
	} else if len(args) != 1 {
		return 2
	}
	plan, err := BuildUpgradePlanV2(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	run, err := confirmPlan(plan, os.Stdin, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if run == nil {
		return 0
	}
	return printUpdaterResult(upgrade.RunUpdaterCommandV2(context.Background(), "run", *run))
}

func confirmPlan(p upgrade.PlanV2, in io.Reader, out io.Writer) (*upgrade.ExecuteRequestV2, error) {
	fmt.Fprintln(out, "发行通道", p.Channel)
	for _, s := range p.Warnings {
		fmt.Fprintln(out, s)
	}
	if p.Strategy == "none" && p.Availability == "current" && p.Health == "healthy" {
		fmt.Fprintln(out, "当前已是最新版本")
		return nil, nil
	}
	if p.Strategy == "bundle" {
		return nil, fmt.Errorf("需要整包升级，请使用对应平台安装器")
	}
	if (p.Strategy != "components" && p.Strategy != "repair") || len(p.Changes) == 0 {
		return nil, fmt.Errorf("暂无可执行的更新计划 %s", strings.Join(p.Problems, "、"))
	}
	for _, c := range p.Changes {
		fmt.Fprintf(out, "%s  %s → %s\n", c.Package, c.From, c.To)
		if len(c.Restart) > 0 {
			fmt.Fprintln(out, "将重启", strings.Join(c.Restart, "、"))
		}
		if c.Package == "gnb" {
			fmt.Fprintln(out, "组网连接可能短暂中断")
		}
	}
	fmt.Fprintf(out, "下载 %.1f KiB，确认执行%s？[y/N] ", float64(p.DownloadSize)/1024, map[bool]string{true: "修复", false: "更新"}[p.Strategy == "repair"])
	scan := bufio.NewScanner(in)
	if !scan.Scan() {
		return nil, scan.Err()
	}
	answer := strings.ToLower(strings.TrimSpace(scan.Text()))
	if answer != "yes" && answer != "y" {
		fmt.Fprintln(out, "已取消")
		return nil, nil
	}
	if !time.Now().Before(p.ExpiresAt) {
		return nil, fmt.Errorf("计划已过期，请重新检查")
	}
	return &upgrade.ExecuteRequestV2{PlanID: p.ID, Generation: p.Generation, Package: p.RequestedPackage, Channel: p.Channel, Key: fmt.Sprintf("cli-%d", time.Now().UnixNano()), Confirmed: true}, nil
}
