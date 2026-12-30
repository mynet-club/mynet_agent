package creds

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDaemonIdentityCommit(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	defer func() {
		daemonIdentity.Lock()
		daemonIdentity.path, daemonIdentity.id, daemonIdentity.fingerprint = "", "", ""
		daemonIdentity.Unlock()
	}()
	path := MachineIDPath() + ".independent"
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	original := MachineIDVersionPrefix + strings.Repeat("a", 32)
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	CacheMachineID()
	fingerprint := DeviceFingerprint()
	if fingerprint != fingerprintForMachine(original) {
		t.Fatal("different fingerprint at startup")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	CacheMachineID()
	if MachineID() != original || DeviceFingerprint() != fingerprint {
		t.Fatal("daemon reread machine identity")
	}
	_, commit, err := PrepareSeparateMachine()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path + ".pending"); err != nil {
		t.Fatal(err)
	}
	if commit() == nil || MachineID() != original {
		t.Fatal("failed commit changed identity")
	}
	next, commit, err := PrepareSeparateMachine()
	if err != nil {
		t.Fatal(err)
	}
	if MachineID() != original {
		t.Fatal("pending identity published early")
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if MachineID() != next || DeviceFingerprint() == fingerprint || DeviceFingerprint() != fingerprintForMachine(next) || resolveMachineID(MachineIDPath()) != next {
		t.Fatal("committed identity not visible to all readers")
	}
}
