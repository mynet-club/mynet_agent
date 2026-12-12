package upgrade

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatchdog_HappyPathCommit(t *testing.T) {
	stateDir := t.TempDir()
	binDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(binDir, "mynetd"), []byte("v0.5.0-old"), 0o755); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1800000000, 0)
	p, err := BeginPending(stateDir, PendingUpgrade{
		Component:   ComponentMynet,
		FromVersion: "v0.5.0",
		ToVersion:   "v0.5.1",
		BinDir:      binDir,
		Files:       []string{"mynetd"},
		StartedAt:   now.Unix(),
		DeadlineSec: 90,
		MaxAttempts: 3,
	})
	if err != nil {
		t.Fatalf("BeginPending: %v", err)
	}

	// 模拟替换为新版本
	if err := os.WriteFile(filepath.Join(binDir, "mynetd"), []byte("v0.5.1-new"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 首次启动在窗口内，不应回滚
	rb, _, err := RecordBootAttempt(stateDir, now.Add(10*time.Second))
	if err != nil || rb {
		t.Fatalf("expected no rollback on 1st healthy boot, got rb=%v err=%v", rb, err)
	}

	// 健康确认提交
	committed, err := CommitPending(stateDir)
	if err != nil || committed == nil || committed.ToVersion != "v0.5.1" {
		t.Fatalf("CommitPending failed: %v, %v", committed, err)
	}

	// pending 文件与回滚目录应已清理，且新二进制保留
	if got, _ := LoadPending(stateDir); got != nil {
		t.Fatal("pending file should be removed after commit")
	}
	if _, err := os.Stat(p.BackupDir); !os.IsNotExist(err) {
		t.Fatal("backup dir should be removed after commit")
	}
	data, _ := os.ReadFile(filepath.Join(binDir, "mynetd"))
	if string(data) != "v0.5.1-new" {
		t.Fatalf("expected new binary retained, got %q", string(data))
	}
}

func TestWatchdog_CrashLoopAutoRollbackAndBlacklist(t *testing.T) {
	stateDir := t.TempDir()
	binDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(binDir, "mynetd"), []byte("v0.5.0-good"), 0o755); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1800000000, 0)
	_, err := BeginPending(stateDir, PendingUpgrade{
		Component:   ComponentMynet,
		FromVersion: "v0.5.0",
		ToVersion:   "v0.5.1-bad",
		BinDir:      binDir,
		Files:       []string{"mynetd"},
		StartedAt:   now.Unix(),
		DeadlineSec: 90,
		MaxAttempts: 2,
	})
	if err != nil {
		t.Fatalf("BeginPending: %v", err)
	}

	// 替换为坏包
	if err := os.WriteFile(filepath.Join(binDir, "mynetd"), []byte("v0.5.1-broken"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 第 1、2 次启动仍在容忍次数内
	for i := 1; i <= 2; i++ {
		rb, _, err := RecordBootAttempt(stateDir, now.Add(time.Duration(i*5)*time.Second))
		if err != nil || rb {
			t.Fatalf("attempt %d should not rollback yet: rb=%v err=%v", i, rb, err)
		}
	}

	// 第 3 次启动超过 MaxAttempts=2，必须自动回滚并拉黑坏版本
	rb, reason, err := RecordBootAttempt(stateDir, now.Add(20*time.Second))
	if err != nil || !rb {
		t.Fatalf("expected automatic rollback on 3rd attempt, got rb=%v err=%v", rb, err)
	}
	if reason == "" {
		t.Fatal("expected non-empty rollback reason")
	}

	data, _ := os.ReadFile(filepath.Join(binDir, "mynetd"))
	if string(data) != "v0.5.0-good" {
		t.Fatalf("expected old good binary restored, got %q", string(data))
	}
	if !IsBlocked(stateDir, ComponentMynet, "v0.5.1-bad") {
		t.Fatal("expected v0.5.1-bad to be blacklisted after rollback")
	}
	if got, _ := LoadPending(stateDir); got != nil {
		t.Fatal("pending record should be cleared after rollback")
	}
}

func TestWatchdog_DeadlineExpiredAutoRollback(t *testing.T) {
	stateDir := t.TempDir()
	binDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(binDir, "utcd"), []byte("utcd-old"), 0o755); err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1800000000, 0)
	_, err := BeginPending(stateDir, PendingUpgrade{
		Component:   ComponentUTC,
		FromVersion: "v0.5.0",
		ToVersion:   "v0.5.1-hang",
		BinDir:      binDir,
		Files:       []string{"utcd"},
		StartedAt:   now.Unix(),
		DeadlineSec: 90,
		MaxAttempts: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "utcd"), []byte("utcd-bad"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 超过 90s 仍未提交，直接回滚
	rb, _, err := RecordBootAttempt(stateDir, now.Add(120*time.Second))
	if err != nil || !rb {
		t.Fatalf("expected deadline rollback, got rb=%v err=%v", rb, err)
	}
	data, _ := os.ReadFile(filepath.Join(binDir, "utcd"))
	if string(data) != "utcd-old" {
		t.Fatalf("expected utcd-old restored, got %q", string(data))
	}
	if !IsBlocked(stateDir, ComponentUTC, "v0.5.1-hang") {
		t.Fatal("expected v0.5.1-hang blacklisted")
	}
}
