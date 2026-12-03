package mynet

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// The launcher replaces itself with GNB: service managers retain the same PID,
// cgroup, signal delivery and restart ownership. It never calls driver.Start.
func cmdUTC(args []string) int {
	if len(args) > 0 && args[0] == "link" {
		return cmdUTCLink(args[1:])
	}
	if len(args) > 0 && args[0] == "authority" {
		return cmdUTCAuthority(args[1:])
	}
	if len(args) > 0 && args[0] == "coordinate" {
		return cmdUTCCoordinate(args[1:])
	}
	if len(args) > 0 && (args[0] == "publish" || args[0] == "publish-peer" || args[0] == "history" || args[0] == "verify" || args[0] == "recover-v2") {
		return cmdUTCProjection(args)
	}
	if len(args) == 0 || args[0] != "driver-run" {
		fmt.Fprintln(os.Stderr, "usage: mynet utc link status|on|off\n       mynet utc authority verify|install-floor [options]\n       mynet utc driver-run --binary PATH -c DIR [--systemd]\n       mynet utc publish -c DIR --binary PATH --file projection.json\n       mynet utc recover-v2 -c DIR --binary PATH [--file projection.json]\n       mynet utc verify -c DIR --file projection.json --boot ID --pid PID (local APPLIED only)")
		return 2
	}
	flags := flag.NewFlagSet("utc driver-run", flag.ContinueOnError)
	binary := flags.String("binary", "", "GNB executable")
	conf := flags.String("c", "", "GNB configuration directory")
	systemd := flags.Bool("systemd", false, "GNB Linux foreground mode")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if *binary == "" || *conf == "" || flags.NArg() != 0 {
		return 2
	}
	d := driver.NewGNBDriver(0)
	d.Binary = *binary
	d.ConfDir = *conf
	// R2 死限（持进程咽喉）：异构建/混批拒起 —— 单元/procd 直启也走这里，
	// 混代共享 ctl block（gnb_es 段错误根因）起前拦下，fail loud。
	if err := utils.CheckGNBSuite(*binary); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	launchArgs, err := d.UTCLaunchArgs()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if *systemd {
		launchArgs = append(launchArgs, "--systemd")
	}
	resolved, err := exec.LookPath(*binary)
	if err == nil {
		err = replaceUTCProcess(resolved, append([]string{resolved}, launchArgs...), os.Environ())
	}
	fmt.Fprintln(os.Stderr, "UTC driver launch:", err)
	return 1
}

func cmdUTCProjection(args []string) int {
	flags := flag.NewFlagSet("utc "+args[0], flag.ContinueOnError)
	conf := flags.String("c", "", "GNB configuration directory")
	binary := flags.String("binary", "", "GNB executable")
	input := flags.String("file", "", "trusted local projection JSON")
	boot := flags.String("boot", "", "independently observed current GNB boot ID")
	pid := flags.Uint64("pid", 0, "independently observed current GNB PID")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if *conf == "" || flags.NArg() != 0 || (args[0] != "history" && args[0] != "recover-v2" && *input == "") {
		return 2
	}
	d := driver.NewGNBDriver(0)
	d.ConfDir = *conf
	d.Binary = *binary
	if args[0] == "history" {
		projection, err := d.ReadUTCProjection(context.Background())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		_ = json.NewEncoder(os.Stdout).Encode(struct {
			State      string                `json:"state"`
			Projection *driver.UTCProjection `json:"projection"`
		}{"WATERMARK", projection})
		return 0
	}
	if args[0] == "recover-v2" && *input == "" {
		stateDir, err := d.PublishUTCRecoveryV2(nil)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		_ = json.NewEncoder(os.Stdout).Encode(struct {
			State    string `json:"state"`
			StateDir string `json:"state_dir"`
		}{"RECOVERED_V2", stateDir})
		return 0
	}
	file, err := os.Open(*input)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 131073))
	if err != nil || len(raw) > 131072 {
		fmt.Fprintln(os.Stderr, "UTC projection input unreadable or too large")
		return 1
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	var projection driver.UTCProjection
	if err = decoder.Decode(&projection); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err = decoder.Decode(new(any)); err != io.EOF {
		fmt.Fprintln(os.Stderr, "UTC projection has trailing data")
		return 1
	}
	if args[0] == "recover-v2" {
		stateDir, err := d.PublishUTCRecoveryV2(&projection)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		_ = json.NewEncoder(os.Stdout).Encode(struct {
			State      string               `json:"state"`
			StateDir   string               `json:"state_dir"`
			ConfigGen  uint64               `json:"config_gen"`
			Projection driver.UTCProjection `json:"projection"`
		}{"RECOVERED_V2", stateDir, projection.ConfigGen, projection})
		return 0
	}
	if args[0] == "publish-peer" {
		if len(projection.Peers) != 1 || projection.ConfigGen != 0 {
			fmt.Fprintln(os.Stderr, "publish-peer needs one peer and config_gen=0")
			return 2
		}
		projection, err = d.PublishUTCPeer(context.Background(), projection.Scope, projection.Instance, projection.LocalID, projection.Peers[0])
	} else if args[0] == "publish" {
		err = d.ApplyUTCProjection(projection)
	} else {
		err = d.VerifyUTCProjection(projection, *boot, *pid, time.Now())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	state := "PUBLISHED"
	if args[0] == "verify" {
		state = "APPLIED"
	}
	_ = json.NewEncoder(os.Stdout).Encode(struct {
		State      string               `json:"state"`
		ConfigGen  uint64               `json:"config_gen"`
		Projection driver.UTCProjection `json:"projection"`
	}{state, projection.ConfigGen, projection})
	return 0
}

// utcLocalAPIBase 本机 localapi（mynetd）基址。UTC 运行时（utcd 链接）归 mynetd
// 托管（ADR-0037 一端一配）：CLI 只做开关/读状态，不直接写 utc_state.json，
// 避免与 mynetd 的内存态分叉。
var utcLocalAPIBase = "http://127.0.0.1:8096"

// utcLinkStatus 是 localapi /api/v1/utc/{status,acceleration} 的读面（子集）。
type utcLinkStatus struct {
	Enabled    bool   `json:"enabled"`
	Configured bool   `json:"configured"`
	Running    bool   `json:"running"`
	ConfigPath string `json:"config_path"`
	StateDir   string `json:"state_dir"`
	Peers      []struct {
		Name string `json:"name"`
	} `json:"peers"`
	LastError string `json:"last_error"`
}

// cmdUTCLink —— mynet utc link status|on|off
//
// 对齐 PC 客户端「本机加速 / UTC」开关：开 = 启用 UTC 链接（mynetd 拉起 utcd），
// 关 = 停掉链接并落盘意图；status 只读。
func cmdUTCLink(args []string) int {
	mode := "status"
	if len(args) > 0 {
		switch args[0] {
		case "on", "enable", "start":
			mode = "on"
		case "off", "disable", "stop":
			mode = "off"
		case "status":
			mode = "status"
		default:
			fmt.Fprintln(os.Stderr, "usage: mynet utc link status|on|off")
			return 2
		}
		if len(args) > 1 {
			fmt.Fprintln(os.Stderr, "usage: mynet utc link status|on|off")
			return 2
		}
	}

	method, path := http.MethodGet, "/api/v1/utc/status"
	var body io.Reader
	if mode != "status" {
		method, path = http.MethodPut, "/api/v1/utc/acceleration"
		body = strings.NewReader(fmt.Sprintf(`{"enabled":%t}`, mode == "on"))
	}

	req, err := http.NewRequest(method, utcLocalAPIBase+path, body)
	if err != nil {
		fmt.Fprintln(os.Stderr, "构造 UTC 请求失败:", err)
		return 1
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 30 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mynetd localapi 不可达（UTC 链接由 mynetd 托管）: %v\n", err)
		return 1
	}
	defer res.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var env struct {
		Success bool           `json:"success"`
		Message string         `json:"message"`
		Reason  string         `json:"reason_code"`
		Data    *utcLinkStatus `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		fmt.Fprintf(os.Stderr, "UTC 响应无法解析（HTTP %d）: %s\n", res.StatusCode, strings.TrimSpace(string(raw)))
		return 1
	}
	if !env.Success || env.Data == nil {
		msg := env.Message
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		if env.Reason != "" {
			msg = env.Reason + ": " + msg
		}
		fmt.Fprintln(os.Stderr, "UTC 操作失败:", msg)
		return 1
	}

	d := env.Data
	fmt.Printf("utc: enabled=%s configured=%s running=%s peers=%d\n",
		yesNo(d.Enabled), yesNo(d.Configured), yesNo(d.Running), len(d.Peers))
	if d.ConfigPath != "" {
		fmt.Printf("config: %s\n", d.ConfigPath)
	}
	if d.StateDir != "" {
		fmt.Printf("state_dir: %s\n", d.StateDir)
	}
	if d.LastError != "" {
		fmt.Printf("last_error: %s\n", d.LastError)
	}
	if mode != "status" && d.Enabled && !d.Running {
		fmt.Fprintln(os.Stderr, "提示：已启用但 utcd 未运行（检查 utcd.conf / 配置是否就绪）")
		return 1
	}
	return 0
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
