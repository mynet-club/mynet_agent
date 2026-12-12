package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func buildTarGzBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestE2E_FullSilentUpgradeTamperRejectionAndCrashLoopRollback 完整端到端演练：
//  1. 两步协议拉取 /d/apps.json -> /d/{product}/manifest.json
//  2. 1 字节签名篡改被拒且旧二进制零修改
//  3. 合法 Ed25519 签名静默安装 utc + mynet_agent 并写入 upgrade_pending.json
//  4. 连续 4 次启动失败触发看门狗自动回滚、恢复旧二进制并拉黑故障版本
//  5. 下一轮 SelectCandidate 自动跳过已拉黑的故障版本
func TestE2E_FullSilentUpgradeTamperRejectionAndCrashLoopRollback(t *testing.T) {
	pubB64, privB64, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	plat := HostPlatform()
	osName, archName := splitPlatformArch(plat)

	agentTgz := buildTarGzBytes(t, map[string][]byte{
		"mynet_agent/mynet":  []byte("#!/bin/sh\necho 'mynet v0.5.0'\n"),
		"mynet_agent/mynetd": []byte("#!/bin/sh\necho 'mynetd v0.5.0'\n"),
	})
	utcTgz := buildTarGzBytes(t, map[string][]byte{
		"utc/utcd": []byte("#!/bin/sh\necho 'utcd v0.5.0'\n"),
	})

	agentSumArr := sha256.Sum256(agentTgz)
	agentSum := hex.EncodeToString(agentSumArr[:])
	utcSumArr := sha256.Sum256(utcTgz)
	utcSum := hex.EncodeToString(utcSumArr[:])

	agentSig, err := SignArtifact(privB64, ArtifactSignMeta{
		Product:  "mynet_agent",
		Version:  "v0.5.0",
		Platform: osName,
		Arch:     archName,
		Filename: "mynet_agent-v0.5.0.tgz",
		Size:     int64(len(agentTgz)),
		SHA256:   agentSum,
	})
	if err != nil {
		t.Fatal(err)
	}
	utcSig, err := SignArtifact(privB64, ArtifactSignMeta{
		Product:  "utc",
		Version:  "v0.5.0",
		Platform: osName,
		Arch:     archName,
		Filename: "utc-v0.5.0.tgz",
		Size:     int64(len(utcTgz)),
		SHA256:   utcSum,
	})
	if err != nil {
		t.Fatal(err)
	}

	tamperSig := false
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/d/apps.json":
			fmt.Fprintf(w, `{"schema_version":"2","products":{"mynet_agent":{"name":"mynet_agent","latest":"v0.5.0","manifest_url":"/d/mynet_agent/manifest.json"},"utc":{"name":"utc","latest":"v0.5.0","manifest_url":"/d/utc/manifest.json"}}}`)
		case "/d/mynet_agent/manifest.json":
			sig := agentSig
			if tamperSig {
				sig = sig[:len(sig)-1] + "X"
				if sig == agentSig {
					sig = sig[:len(sig)-1] + "Y"
				}
			}
			fmt.Fprintf(w, `{"schema_version":"2","project":"mynet_agent","latest_stable":"v0.5.0","versions":{"v0.5.0":{"channel":"stable","rollout_percent":100,"artifacts":[{"os":%q,"arch":%q,"file":"mynet_agent-v0.5.0.tgz","url":"%s/d/mynet_agent-v0.5.0.tgz","sha256":%q,"size":%d,"signature":%q,"ext":"tgz","kind":"archive"}]}}}`,
				osName, archName, srv.URL, agentSum, len(agentTgz), sig)
		case "/d/utc/manifest.json":
			fmt.Fprintf(w, `{"schema_version":"2","project":"utc","latest_stable":"v0.5.0","versions":{"v0.5.0":{"channel":"stable","rollout_percent":100,"artifacts":[{"os":%q,"arch":%q,"file":"utc-v0.5.0.tgz","url":"%s/d/utc-v0.5.0.tgz","sha256":%q,"size":%d,"signature":%q,"ext":"tgz","kind":"archive"}]}}}`,
				osName, archName, srv.URL, utcSum, len(utcTgz), utcSig)
		case "/d/mynet_agent-v0.5.0.tgz":
			_, _ = w.Write(agentTgz)
		case "/d/utc-v0.5.0.tgz":
			_, _ = w.Write(utcTgz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	binDir := t.TempDir()
	stateDir := t.TempDir()
	origMynet := []byte("#!/bin/sh\necho 'mynet v0.4.0'\n")
	origMynetd := []byte("#!/bin/sh\necho 'mynetd v0.4.0'\n")
	if err := os.WriteFile(filepath.Join(binDir, "mynet"), origMynet, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "mynetd"), origMynetd, 0o755); err != nil {
		t.Fatal(err)
	}

	svc := NewService(srv.URL)

	// 场景 A：签名篡改必须拒绝且旧二进制零修改
	tamperSig = true
	all, err := svc.Fetch(srv.URL)
	if err != nil {
		t.Fatalf("Fetch (tampered): %v", err)
	}
	cand, _ := SelectCandidate(all, CandidateRequest{
		Component: ComponentMynet, Platform: plat, CurrentVersion: "v0.4.0", Channel: "stable", NodeID: "node-e2e",
	})
	if cand == nil {
		t.Fatal("应选中候选版本 v0.5.0")
	}
	err = InstallWith(*cand, InstallOptions{
		BinDir: binDir, StateDir: stateDir, FromVersion: "v0.4.0",
		RequireSignature: true, TrustedPublicKeys: []string{pubB64},
		HealthCheck: func(string) error { return nil },
	})
	if err == nil {
		t.Fatal("篡改签名必须拒绝安装")
	}
	if got, _ := os.ReadFile(filepath.Join(binDir, "mynet")); !bytes.Equal(got, origMynet) {
		t.Fatal("验签失败后旧二进制不应被改动")
	}

	// 场景 B：合法签名静默升级 utc -> mynet_agent
	tamperSig = false
	all, err = svc.Fetch(srv.URL)
	if err != nil {
		t.Fatalf("Fetch (valid): %v", err)
	}
	utcCand, _ := SelectCandidate(all, CandidateRequest{
		Component: ComponentUTC, Platform: plat, CurrentVersion: "0.0.0", Channel: "stable", NodeID: "node-e2e",
	})
	if utcCand == nil {
		t.Fatal("应选中 utc v0.5.0")
	}
	if err := InstallWith(*utcCand, InstallOptions{
		BinDir: binDir, RequireSignature: true, TrustedPublicKeys: []string{pubB64},
		HealthCheck: func(string) error { return nil },
	}); err != nil {
		t.Fatalf("安装 utc 失败: %v", err)
	}
	if _, err := os.Stat(filepath.Join(binDir, "utcd")); err != nil {
		t.Fatalf("utcd 未落盘: %v", err)
	}

	agentCand, _ := SelectCandidate(all, CandidateRequest{
		Component: ComponentMynet, Platform: plat, CurrentVersion: "v0.4.0", Channel: "stable", NodeID: "node-e2e",
	})
	if err := InstallWith(*agentCand, InstallOptions{
		BinDir: binDir, StateDir: stateDir, FromVersion: "v0.4.0",
		RequireSignature: true, TrustedPublicKeys: []string{pubB64},
		HealthCheck: func(string) error { return nil },
	}); err != nil {
		t.Fatalf("安装 mynet_agent 失败: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(binDir, "mynet")); bytes.Equal(got, origMynet) {
		t.Fatal("升级后 mynet 应为新版二进制")
	}

	// 场景 C：连续 4 次启动崩溃触发看门狗自动回滚 + 拉黑 v0.5.0
	now := time.Now()
	for i := 1; i <= 3; i++ {
		rb, _, err := RecordBootAttempt(stateDir, now)
		if err != nil || rb {
			t.Fatalf("第 %d 次启动不应提前回滚: rb=%v err=%v", i, rb, err)
		}
	}
	rb, why, err := RecordBootAttempt(stateDir, now)
	if err != nil || !rb {
		t.Fatalf("第 4 次启动必须触发自动回滚: rb=%v why=%q err=%v", rb, why, err)
	}
	if got, _ := os.ReadFile(filepath.Join(binDir, "mynet")); !bytes.Equal(got, origMynet) {
		t.Fatalf("自动回滚后应恢复旧版 mynet，实得 %q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(binDir, "mynetd")); !bytes.Equal(got, origMynetd) {
		t.Fatalf("自动回滚后应恢复旧版 mynetd，实得 %q", string(got))
	}
	if !IsBlocked(stateDir, ComponentMynet, "v0.5.0") {
		t.Fatal("自动回滚后应拉黑 v0.5.0")
	}

	// 场景 D：下一轮巡检自动跳过已拉黑的 v0.5.0
	nextCand, reason := SelectCandidate(all, CandidateRequest{
		Component: ComponentMynet, Platform: plat, CurrentVersion: "v0.4.0", Channel: "stable", NodeID: "node-e2e",
		IsBlocked: func(c Component, v string) bool { return IsBlocked(stateDir, c, v) },
	})
	if nextCand != nil {
		t.Fatalf("已拉黑版本不应再次被选中: %+v", nextCand)
	}
	if reason == "" {
		t.Fatal("跳过拉黑版本应给出明确原因")
	}
}
