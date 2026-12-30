package localapi

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"

	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Only a paired development build can install a local bundle. Never accept a
// path, URL, digest, shell fragment or version from MCP input.
var openWrtBuild string // injected at link time: version:cliSHA256:daemonSHA256

//go:embed openwrt_upgrade.sh
var routerWorker string

type routerPlan struct {
	release                                 *routerRelease
	version, cli, daemon, oldCLI, oldDaemon string
}

var routerVersion = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,95}$")
var routerNode = regexp.MustCompile("^[0-9]{1,20}$")

func routerDigest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func pairedRouter() (*routerPlan, error) {
	fields := strings.Split(openWrtBuild, ":")
	if len(fields) != 3 || !routerVersion.MatchString(fields[0]) || !proofPattern.MatchString(fields[1]) || !proofPattern.MatchString(fields[2]) {
		return nil, errors.New("目标为 OpenWrt，当前服务没有绑定可信的 x86_64 配套程序，未执行变更")
	}
	return &routerPlan{version: fields[0], cli: fields[1], daemon: fields[2]}, nil
}

func (r *routerPlan) bundle() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(filepath.Dir(exe), "openwrt-amd64")
	if r.release != nil {
		staged, e := r.release.stage()
		if e != nil {
			return "", e
		}
		defer staged.Cleanup()
		dir = filepath.Join(staged.PayloadDir, "bin")
		cli, daemon := staged.Manifest.Files["bin/mynet"], staged.Manifest.Files["bin/mynetd"]
		if !proofPattern.MatchString(cli) || !proofPattern.MatchString(daemon) || (r.cli != "" && (r.cli != cli || r.daemon != daemon)) {
			return "", errors.New("官方程序摘要不匹配")
		}
		r.cli, r.daemon = cli, daemon
	}
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, f := range []struct{ name, hash string }{{"mynet", r.cli}, {"mynetd", r.daemon}, {"worker.sh", ""}} {
		data := []byte(routerWorker)
		if f.hash != "" {
			path := filepath.Join(dir, f.name)
			info, e := os.Lstat(path)
			if e != nil || !info.Mode().IsRegular() || info.Size() > 32<<20 {
				return "", errors.New("缺少 OpenWrt 配套程序或类型异常")
			}
			data, err = os.ReadFile(path)
			if err != nil || routerDigest(data) != f.hash {
				return "", errors.New("OpenWrt 配套程序与构建指纹不符，已停止")
			}
		}
		if err = tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0755, Size: int64(len(data))}); err != nil {
			return "", err
		}
		if _, err = tw.Write(data); err != nil {
			return "", err
		}
	}
	if err = tw.Close(); err != nil {
		return "", err
	}
	if err = gz.Close(); err != nil {
		return "", err
	}
	return b.String(), nil
}

func (o *networkOperation) routerGuard(action, plan string) (upgradeProof, error) {
	var p upgradeProof
	var err error
	var body, identity string
	r := o.router
	switch action {
	case "preview":
		if r == nil {
			r, err = pairedRouter()
		}
		if err != nil {
			return p, err
		}
		if _, err = r.bundle(); err != nil {
			return p, err
		}
	case "apply", "rollback":
		if r == nil || !proofPattern.MatchString(plan) || plan != o.before.Plan {
			return p, errors.New("OpenWrt 升级计划不匹配")
		}
		identity = strings.Join([]string{o.before.Node, o.before.Public, o.before.Storage}, ":")
		if action == "apply" {
			if r.release != nil {
				fresh, e := releaseRouter(r.release.target.SDKSeries, r.release.scope.Channel)
				if e != nil {
					o.failureCode = "index_unavailable"
					return p, errors.New("签名索引复核失败")
				}
				if fresh.version != r.version || fresh.release.candidate.SHA256 != r.release.candidate.SHA256 {
					o.failureCode = "index_changed"
					return p, errors.New("签名索引已变更或不可用，请重新预览")
				}
				fresh.cli, fresh.daemon = r.cli, r.daemon
				body, err = fresh.bundle()
				if err != nil {
					o.failureCode = "package_validation_failed"
					if errors.Is(err, errRouterTransport) {
						o.failureCode = "download_interrupted"
					}
				}
			} else {
				body, err = r.bundle()
			}
			if err != nil {
				return p, err
			}
		}
	case "inspect":
	default:
		return p, errors.New("无效的 OpenWrt 操作")
	}
	args := []string{action, o.id, identity, r.oldCLI, r.oldDaemon, r.cli, r.daemon, r.version, routerDigest([]byte(routerWorker))}
	for i, a := range args {
		args[i] = shellSingleQuote(a)
	}
	// Dropbear limits the command length. Send the fixed worker on the first
	// stdin line, then leave the binary tar stream untouched for ash.
	script := "set -- " + strings.Join(args, " ") + "\n" + `IFS= read -r code || exit 1
worker=$(printf '%b' "$code") || exit 1
exec sh -c "$worker" sh "$@"`
	// BusyBox ash has printf but many OpenWrt images omit base64.
	var encoded strings.Builder
	for _, b := range []byte(routerWorker) {
		fmt.Fprintf(&encoded, `\0%03o`, b)
	}
	body = encoded.String() + "\n" + body
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	var raw string
	if action == "apply" {
		o.failureCode = "dispatch_unconfirmed"
	}
	if mcpRemoteExecOverride != nil {
		raw, err = mcpRemoteExecOverride(ctx, "ssh", o.target, o.port, "", body, script)
	} else {
		raw, err = runRemoteShellOutput(ctx, "ssh", o.target, o.port, "", body, script, false)
	}
	if err != nil {
		return p, errors.New("OpenWrt 检查未通过，请核对 x86_64、活动身份、在线状态、可用空间与程序快照")
	}
	if action == "apply" || action == "rollback" {
		if strings.TrimSpace(raw) != "queued" {
			return p, errors.New("设备未确认排队")
		}
		return o.before, nil
	}
	f := strings.Fields(raw)
	if len(f) != 10 || !routerNode.MatchString(f[0]) || !routerVersion.MatchString(f[3]) {
		return p, errors.New("OpenWrt 身份或版本证据不完整")
	}
	for _, i := range []int{1, 2, 4, 5} {
		if !proofPattern.MatchString(f[i]) {
			return p, errors.New("OpenWrt 指纹无效")
		}
	}
	for _, v := range f[6:9] {
		if v != "1" && v != "0" {
			return p, errors.New("OpenWrt 状态无效")
		}
	}
	p = upgradeProof{Node: f[0], Public: f[1], Storage: f[2], Version: f[3], Platform: "openwrt/amd64", Channel: "local-dev", Healthy: f[6] == "1", Pending: f[7] == "1", Target: r.version}
	if r.release != nil {
		p.Channel = r.release.scope.Channel
	}
	if action == "preview" {
		if p.Version == r.version && (f[4] != r.cli || f[5] != r.daemon) {
			return p, errors.New("同版本程序指纹不同，请核对构建")
		}
		r.oldCLI, r.oldDaemon = f[4], f[5]
		p.Plan = routerDigest([]byte(strings.Join([]string{o.target, fmt.Sprint(o.port), raw, openWrtBuild, p.Channel, r.version, r.cli, r.daemon}, "|")))
		o.router = r
		return p, nil
	}
	p.Plan = o.before.Plan
	p.routerResult = f[9]
	switch {
	case p.Pending:
	case f[4] == r.cli && f[5] == r.daemon && p.Version == r.version:
		p.Target = o.before.Version
		p.Rollback = f[8] == "1"
		if f[9] != "verified" || !p.Rollback {
			p.Healthy = false
		}
	case f[4] == r.oldCLI && f[5] == r.oldDaemon && p.Version == o.before.Version:
	default:
		return p, errors.New("程序指纹或版本异常，停止后续操作")
	}
	return p, nil
}

// A failed identity check must stay latched. This independent read-only path
// can establish whether the old programs were restored, never key continuity.
func routerReceipt(args netArgs) (any, bool) {
	id, target, port := strArg(args, "operation_id"), strArg(args, "target"), intArg(args, "port", 22)
	if !regexp.MustCompile("^[a-f0-9]{32}$").MatchString(id) || validateSSHTarget(target) != nil || port < 1 || port > 65535 {
		return netError("目标或操作号无效")
	}
	script := "dir=/usr/sbin/.mynet-upgrade-" + id + "\n" + `set -eu
test -f /etc/openwrt_release
test -d "$dir" && test ! -L "$dir" || exit 1
result=$(cat "$dir/result")
case "$result" in pending|verified|restored|recovery_failed) ;; *) exit 1;; esac
same=1
for n in mynet mynetd; do
 test -f "$dir/old/$n" && test ! -L "$dir/old/$n" || exit 1
 cmp -s "$dir/old/$n" "/usr/sbin/$n" || same=0
done
node=$(jsonfilter -i /etc/mynet/conf/mode.json -e '@.active.node_id')
case "$node" in ''|*[!0-9]*) exit 1;; esac
key=/etc/mynet/conf/online/$node/security/$node
test -f "$key.private" && test ! -L "$key.private" || exit 1
inode=$(ls -in "$key.private" | awk '{print $1}')
gateway=$(curl -fsS -m 3 http://127.0.0.1:8096/api/v1/status | jsonfilter -e '@.data.gateway.connected')
printf '%s %s %s %s %s\n' "$result" "$same" "$node" "$inode" "$gateway"`
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var raw string
	var err error
	if mcpRemoteExecOverride != nil {
		raw, err = mcpRemoteExecOverride(ctx, "ssh", target, port, "", "", script)
	} else {
		raw, err = runRemoteShellOutput(ctx, "ssh", target, port, "", "", script, false)
	}
	f := strings.Fields(raw)
	if err != nil || len(f) != 5 || !routerNode.MatchString(f[2]) || !routerNode.MatchString(f[3]) || !regexp.MustCompile("^(pending|verified|restored|recovery_failed)$").MatchString(f[0]) {
		return netError("未取得有效设备回执")
	}
	return netArgs{"state": "receipt_only", "device_result": f[0], "matches_backup": f[1] == "1", "node_id": f[2], "storage_inode": f[3], "gateway_connected": f[4] == "true", "message": "仅核对程序与设备回执，不能据此认定身份连续。"}, false
}
