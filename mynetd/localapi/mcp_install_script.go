package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Keep this gate inside the same remote shell as the installer as well as the
// read-only probe. A partial installation must not trigger a second claim.
const freshHostCheck = `
fresh_host(){
 if command -v mynet >/dev/null 2>&1; then return 1; fi
 for p in /opt/mynet/bin/mynet /opt/mynet/active /opt/mynet/conf/mode.json /etc/mynet/conf/mode.json /usr/sbin/mynet /usr/lib/mynet/receipt.json /usr/lib/mynet/active /etc/init.d/mynetd /etc/mynet/driver/gnb/bin/gnb; do
   if [ -e "$p" ] || [ -L "$p" ]; then return 1; fi
 done
 return 0
}
`
const freshHostProbe = freshHostCheck + `
if fresh_host; then echo FRESH_HOST=yes; else echo FRESH_HOST=no; fi
`

func officialInstaller(osName, channel string) (string, string, error) {
	if (osName != "openwrt" && osName != "linux") || (channel != "stable" && channel != "beta" && channel != "dev") {
		return "", "", errors.New("无效的安装平台或渠道")
	}
	url := defaultMCPCTLBaseURL + "/d/install/" + osName + ".sh?channel=" + channel
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(url)
	if err != nil {
		return "", "", err
	}
	defer res.Body.Close()
	buf, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	body := string(buf)
	if err != nil || res.StatusCode != 200 || len(buf) >= 1<<20 || !strings.HasPrefix(body, "#!/bin/sh\n# MyNet ") || !strings.Contains(body, "\nCHANNEL='"+channel+"'\n") || !strings.Contains(body, "sha256sum") {
		return "", "", errors.New("该渠道无可核验的官方一键安装脚本")
	}
	return body, url, nil
}

func installPreflight(resp netArgs, pf map[string]string, platform, channel string) {
	reject := func(reason string) {
		resp["preflight_ok"] = false
		resp["message"] = reason
		resp["preflight_warning"] = reason
	}
	if pf["fresh_host"] != "yes" || pf["existing_mynet"] != "none" {
		reject("未确认空白设备，已有 MyNet 请使用远端原位升级，禁止重新认领")
		return
	}
	if platform == "linux" && (pf["os"] != "Linux" || pf["init"] != "systemd") {
		reject("需要 Linux systemd 设备")
		return
	}
	body, url, err := officialInstaller(platform, channel)
	if err != nil {
		reject(err.Error())
		return
	}
	arch := normalizeRemoteArch(pf["arch"])
	series := pf["series"]
	idx := signedInstallerPlan(platform, arch, series, pf["pkg_mgr"], channel)
	if idx["artifacts_resolved"] != true {
		reject("官方签名索引中没有可核验的匹配安装包")
		resp["warnings"] = idx["warnings"]
		return
	}
	art := idx["artifacts"].([]netArgs)[0]
	selector := arch
	if platform == "openwrt" {
		selector = series + ":" + arch
	}
	_, tail, ok := strings.Cut(body, "\n  "+selector+")")
	block, _, end := strings.Cut(tail, ";;")
	if !ok || !end || !strings.Contains(block, art["url"].(string)) || !strings.Contains(block, art["sha256"].(string)) {
		reject("官方安装脚本与目标签名索引不一致")
		return
	}
	resp["artifacts"] = idx["artifacts"]
	resp["installer_url"] = url
	resp["installer_sha256"] = routerDigest([]byte(body))
}

func runOfficialInstaller(exec remoteExecFunc, transport, target string, port int, user, platform, channel, gateways, pin string) (string, error) {
	body, _, err := officialInstaller(platform, channel)
	if err != nil {
		return "", err
	}
	if pin == "" || pin != routerDigest([]byte(body)) {
		return "", errors.New("安装脚本已变化，请重新预览")
	}
	script := "set -eu\n" + freshHostCheck + `
fresh_host || exit 72
umask 077
work=$(mktemp -d /tmp/mynet-install.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
cat >"$work/install.sh"
echo "` + pin + `  $work/install.sh" | sha256sum -c - >/dev/null
`
	if platform == "linux" {
		script += `test ! -f /etc/openwrt_release
test -d /run/systemd/system
MYNET_GATEWAYS=` + shellSingleQuote(gateways) + ` sh "$work/install.sh" --skip-onboard >&2
/opt/mynet/bin/mynet version | head -n1`
	} else {
		script += `test -f /etc/openwrt_release
sh "$work/install.sh" >&2
MYNET_HOME=/etc/mynet mynet version | head -n1`
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteDeployCmdTimeout)
	defer cancel()
	out, err := exec(ctx, transport, target, port, user, body, script)
	lines := nonEmptyLines(out)
	if err != nil || len(lines) == 0 || !routerVersion.MatchString(lines[len(lines)-1]) {
		return "", fmt.Errorf("安装或版本核验未通过，请检查远端状态，未发起认领")
	}
	return lines[len(lines)-1], nil
}

func verifyRemoteClaim(exec remoteExecFunc, transport, target string, port int, user, platform, node string) bool {
	cmd := "MYNET_HOME=/opt/mynet /opt/mynet/bin/mynet"
	if platform == "openwrt" {
		cmd = "MYNET_HOME=/etc/mynet mynet"
	}
	ctx, cancel := context.WithTimeout(context.Background(), remoteDeployProbeTimeout)
	defer cancel()
	raw, err := exec(ctx, transport, target, port, user, "", cmd+" node-status --json")
	if at := strings.IndexByte(raw, '{'); at >= 0 {
		raw = raw[at:]
	}
	var status struct {
		Node     string `json:"node_id"`
		State    string
		Mismatch bool `json:"config_mismatch"`
	}
	return err == nil && node != "" && json.Unmarshal([]byte(raw), &status) == nil && status.Node == node && status.State == "RUNNING" && !status.Mismatch
}
