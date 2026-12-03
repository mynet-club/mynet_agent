package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/mynetd/commands"
)

func TestLocalResultReporter_ReportsSuccess(t *testing.T) {
	var got commands.Result
	report := func(_ context.Context, res commands.Result) error {
		got = res
		return nil
	}
	fn := localResultReporter(report)
	fn("c1", true, "config refreshed", "lua")
	if got.ID != "c1" || !got.OK {
		t.Fatalf("got %+v", got)
	}
	if got.Stdout != "config refreshed" {
		t.Fatalf("stdout=%q", got.Stdout)
	}
	if got.Stderr != "executor=lua" {
		t.Fatalf("stderr=%q", got.Stderr)
	}
}

func TestLocalResultReporter_ReportsFailure(t *testing.T) {
	var got commands.Result
	report := func(_ context.Context, res commands.Result) error {
		got = res
		return nil
	}
	fn := localResultReporter(report)
	fn("c2", false, "mynet binary not found", "lua")
	if got.OK {
		t.Fatal("expected failure")
	}
	if got.Error != "mynet binary not found" {
		t.Fatalf("error=%q", got.Error)
	}
}

func TestLocalResultReporter_NilReportDoesNotPanic(t *testing.T) {
	fn := localResultReporter(nil)
	fn("c3", true, "ok", "lua") // 不应 panic
}

func TestLocalResultReporter_PropagatesReportError(t *testing.T) {
	// 上报失败不得 panic；由 logger 记录。这里只验证回调仍被调用且不吞。
	called := false
	report := func(_ context.Context, _ commands.Result) error {
		called = true
		return errors.New("transport down")
	}
	fn := localResultReporter(report)
	fn("c4", false, "x", "mynet")
	if !called {
		t.Fatal("report should be called even if it errors")
	}
}

func TestPlanLuaScript_AllowsKnownSubcommands(t *testing.T) {
	for _, argv := range [][]string{
		{"apply", "--auto"},
		{"apply", "--clear"},
		{"refresh-routes", "--auto"},
		{"refresh-config", "--auto"},
		{"refresh-address", "--auto"},
		{"metrics", "--json"},
		{"detector", "--json"},
	} {
		script, err := planLuaScript(argv)
		if err != nil {
			t.Fatalf("argv=%v: %v", argv, err)
		}
		if !strings.Contains(script, "MYNET_ARGV") {
			t.Fatalf("argv=%v script must read MYNET_ARGV", argv)
		}
	}
}

func TestPlanLuaScript_RejectsUnknown(t *testing.T) {
	if _, err := planLuaScript([]string{"curl", "http://evil"}); err == nil {
		t.Fatal("curl must be rejected")
	}
	if _, err := planLuaScript(nil); err == nil {
		t.Fatal("empty argv must fail")
	}
}

func TestSelectExecutor_DefaultIsMynet(t *testing.T) {
	t.Setenv("MYNET_EXECUTOR", "")
	if executorKind() != "mynet" {
		t.Fatalf("kind=%s", executorKind())
	}
}

// O1：config/setup/plugin 在 Lua 执行器下必须改走 Go 二进制；proxy 同理
// （client 分流的落地是 L6，Lua 侧已退役，走 Lua 桩会报「不支持子命令: proxy」）。
// service 同理：它是编排（投影→起进程→装路由），Lua 桩只有「持进程」半条链。
func TestGoNativeInLua(t *testing.T) {
	for _, cmd := range []string{"config", "setup", "plugin", "proxy", "service", "node-status", "route"} {
		if !goNativeInLua(cmd) {
			t.Fatalf("%s 应走 Go", cmd)
		}
	}
	for _, cmd := range []string{"apply", "metrics", "detector", "nodes", ""} {
		if goNativeInLua(cmd) {
			t.Fatalf("%s 不应走 Go（Lua 有实现）", cmd)
		}
	}
}

// 防回归：Lua 脚本不得再把 config 当 status 的别名合成桩（那样会把
// localapi 的 identity/runtime/tenants/connect/keys 全带偏）。
func TestLuaScriptDoesNotStubConfig(t *testing.T) {
	if strings.Contains(luaRunnerScript, `cmd == "status" or cmd == "config"`) {
		t.Fatal("Lua 脚本仍把 config 当 status 别名 —— config 必须整条交给 Go")
	}
}

func TestSelectExecutor_LuaWhenEnvSet(t *testing.T) {
	t.Setenv("MYNET_EXECUTOR", "lua")
	if executorKind() != "lua" {
		t.Fatalf("kind=%s", executorKind())
	}
}

func TestLuaApplyClearPropagatesResult(t *testing.T) {
	bin, err := exec.LookPath(luaBin())
	if err != nil {
		t.Skipf("Lua interpreter required for runner behavior test: %v", err)
	}
	t.Setenv("MYNET_LUA", bin)
	dir := t.TempDir()
	moduleDir := filepath.Join(dir, "luci", "model", "mynet")
	if err := os.MkdirAll(moduleDir, 0700); err != nil {
		t.Fatal(err)
	}
	// Only this stub is reachable: no host LuCI modules or OS route operations.
	t.Setenv("LUA_PATH", filepath.Join(dir, "?.lua"))
	for _, tc := range []struct {
		name, result, stdout, stderr string
		wantErr                      bool
	}{
		{"success", "true", "cleared", "", false},
		{"failure", `false, "route cleanup denied"`, "", "route cleanup denied", true},
		{"missing_error", "false", "", "clear routes failed", true},
		{"missing_result", "nil", "", "clear routes failed", true},
		{"non_boolean_result", `"true"`, "", "clear routes failed", true},
	} {
		for _, command := range []string{"apply", "refresh-routes"} {
			t.Run(command+"/"+tc.name, func(t *testing.T) {
				stub := `return {
  clear_routes = function(id)
    assert(id == 123, "node id not forwarded")
    return ` + tc.result + `
  end,
  apply_routes = function() error("must not apply during clear") end
}`
				if err := os.WriteFile(filepath.Join(moduleDir, "node.lua"), []byte(stub), 0600); err != nil {
					t.Fatal(err)
				}
				out, err := execLua([]string{command, "--clear", "--node-id", "123"})
				if (err != nil) != tc.wantErr {
					t.Fatalf("err=%v, wantErr=%v, out=%v", err, tc.wantErr, out)
				}
				m, ok := out.(map[string]any)
				if !ok || m["stdout"] != tc.stdout || m["stderr"] != tc.stderr {
					t.Fatalf("out=%v, want stdout=%q stderr=%q", out, tc.stdout, tc.stderr)
				}
			})
		}
	}
}
