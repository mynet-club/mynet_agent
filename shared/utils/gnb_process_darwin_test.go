package utils

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinNativeArgs(t *testing.T) {
	raw, err := unix.SysctlRaw("kern.procargs2", os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	args, err := darwinArgs(raw)
	if err != nil || len(args) != len(os.Args) || args[0] != os.Args[0] {
		t.Fatal("argv mismatch", err)
	}
	if _, err := darwinArgs(raw[:4]); err == nil {
		t.Fatal("accepted truncated record")
	}
}
