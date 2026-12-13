package creds

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMachineIDDeterministicAndSavedToStateDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("MYNET_HOME", tmp)

	first := MachineID()
	if !isNormalizedMachineID(first) {
		t.Fatalf("expected normalized v1:<32hex>, got %q", first)
	}

	stateFile := filepath.Join(tmp, "state", "machine-id")
	b, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("expected state/machine-id to be written: %v", err)
	}
	if strings.TrimSpace(string(b)) != first {
		t.Fatalf("state/machine-id mismatch: file=%q, mem=%q", strings.TrimSpace(string(b)), first)
	}

	// 清空 MYNET_HOME 后重算：同机应算出完全一致的机器码（macOS/Linux 有硬件源）
	tmp2 := t.TempDir()
	t.Setenv("MYNET_HOME", tmp2)
	second := MachineID()
	if readHardwareID() != "" && second != first {
		t.Fatalf("expected deterministic hardware machine_id across clean MYNET_HOME: %q vs %q", first, second)
	}
}

func TestNormalizeMachineIDFormat(t *testing.T) {
	a := normalizeMachineID("darwin", "ABCDEF-1234")
	b := normalizeMachineID("darwin", "  abcdef-1234 \n")
	if a != b {
		t.Fatalf("expected case/whitespace-insensitive match: %q vs %q", a, b)
	}
	if !isNormalizedMachineID(a) || len(a) != 35 {
		t.Fatalf("unexpected format %q (len=%d)", a, len(a))
	}
}

func TestSeparateMachineRetry(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	old := MachineID()
	first, _, err := PrepareSeparateMachine()
	if err != nil || first == old || MachineID() != old {
		t.Fatal("premature switch", err)
	}
	second, commit, err := PrepareSeparateMachine()
	if err != nil || first != second {
		t.Fatal("retry created another identity", err)
	}
	if err = commit(); err != nil || MachineID() != second {
		t.Fatal("independent identity lost", err)
	}
}
