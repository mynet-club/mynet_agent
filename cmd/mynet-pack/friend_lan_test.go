package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
)

func writeTestBinary(t *testing.T, payload, binName string, content []byte) string {
	t.Helper()
	binDir := filepath.Join(payload, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	p := filepath.Join(binDir, binName)
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatalf("write %s: %v", binName, err)
	}
	return p
}

func binFilename(base, targetOS string) string {
	if targetOS == "windows" {
		return base + ".exe"
	}
	return base
}

func makeValidGNBPayload(t *testing.T, targetOS string) string {
	t.Helper()
	dir := t.TempDir()
	data := []byte("\x7fELF\x00padding friend-lan.ready \x00 #fl1p: \x00 friend-lan.lease #fl1end: end")
	writeTestBinary(t, dir, binFilename("gnb", targetOS), data)
	return dir
}

func makeValidAgentPayload(t *testing.T, targetOS string) string {
	t.Helper()
	dir := t.TempDir()
	mynetdData := []byte("\x7fELF\x00 friend-lan.ready \x00 /api/v1/node/friend-lan \x00")
	mynetData := []byte("\x7fELF\x00 #fl1p: \x00 friend-lan.applied \x00")
	writeTestBinary(t, dir, binFilename("mynetd", targetOS), mynetdData)
	writeTestBinary(t, dir, binFilename("mynet", targetOS), mynetData)
	return dir
}

func TestFriendLANPayloadValidAcrossPlatforms(t *testing.T) {
	platforms := []string{"linux", "openwrt", "darwin", "windows"}
	for _, targetOS := range platforms {
		t.Run("gnb/"+targetOS, func(t *testing.T) {
			payload := makeValidGNBPayload(t, targetOS)
			if err := checkFriendLANPayload("gnb", targetOS, payload); err != nil {
				t.Fatalf("expected valid gnb payload for %s, got error: %v", targetOS, err)
			}
		})
		t.Run("mynet-agent/"+targetOS, func(t *testing.T) {
			payload := makeValidAgentPayload(t, targetOS)
			if err := checkFriendLANPayload("mynet-agent", targetOS, payload); err != nil {
				t.Fatalf("expected valid mynet-agent payload for %s, got error: %v", targetOS, err)
			}
		})
	}
}

func TestFriendLANPayloadUnrelatedProductSkipped(t *testing.T) {
	emptyDir := t.TempDir()
	for _, product := range []string{"mynet-desktop", "mynet-tray", "mynet-updater", "other-tool", ""} {
		if err := checkFriendLANPayload(product, "linux", emptyDir); err != nil {
			t.Fatalf("expected unrelated product %q to be skipped, got error: %v", product, err)
		}
	}
}

func TestFriendLANPayloadUnsupportedOSRejected(t *testing.T) {
	payload := makeValidGNBPayload(t, "linux")
	for _, product := range []string{"gnb", "mynet-agent"} {
		for _, badOS := range []string{"", "freebsd", "android", "win32"} {
			err := checkFriendLANPayload(product, badOS, payload)
			if err == nil {
				t.Fatalf("expected error for product %q with unsupported OS %q", product, badOS)
			}
			if !strings.Contains(err.Error(), "unsupported target OS") {
				t.Fatalf("unexpected error for %s/%s: %v", product, badOS, err)
			}
		}
	}
}

func TestFriendLANPayloadMissingMarkers(t *testing.T) {
	t.Run("gnb missing each marker", func(t *testing.T) {
		cases := []struct {
			name    string
			content string
			missing string
		}{
			{"missing ready", "#fl1p: friend-lan.lease", "friend-lan.ready"},
			{"missing fl1p", "friend-lan.ready friend-lan.lease", "#fl1p:"},
			{"missing lease", "friend-lan.ready #fl1p:", "friend-lan.lease"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				writeTestBinary(t, dir, "gnb", []byte(tc.content))
				err := checkFriendLANPayload("gnb", "linux", dir)
				if err == nil {
					t.Fatalf("expected error when missing %s", tc.missing)
				}
				if !strings.Contains(err.Error(), tc.missing) {
					t.Fatalf("expected error to mention %q, got: %v", tc.missing, err)
				}
			})
		}
	})

	t.Run("mynet-agent missing mynetd markers", func(t *testing.T) {
		cases := []struct {
			name    string
			content string
			missing string
		}{
			{"missing ready", "/api/v1/node/friend-lan", "friend-lan.ready"},
			{"missing api", "friend-lan.ready", "/api/v1/node/friend-lan"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				writeTestBinary(t, dir, "mynetd", []byte(tc.content))
				writeTestBinary(t, dir, "mynet", []byte("#fl1p: friend-lan.applied"))
				err := checkFriendLANPayload("mynet-agent", "darwin", dir)
				if err == nil {
					t.Fatalf("expected error when mynetd missing %s", tc.missing)
				}
				if !strings.Contains(err.Error(), tc.missing) {
					t.Fatalf("expected error to mention %q, got: %v", tc.missing, err)
				}
			})
		}
	})

	t.Run("mynet-agent missing mynet markers", func(t *testing.T) {
		cases := []struct {
			name    string
			content string
			missing string
		}{
			{"missing fl1p", "friend-lan.applied", "#fl1p:"},
			{"missing applied", "#fl1p:", "friend-lan.applied"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				writeTestBinary(t, dir, "mynetd.exe", []byte("friend-lan.ready /api/v1/node/friend-lan"))
				writeTestBinary(t, dir, "mynet.exe", []byte(tc.content))
				err := checkFriendLANPayload("mynet-agent", "windows", dir)
				if err == nil {
					t.Fatalf("expected error when mynet.exe missing %s", tc.missing)
				}
				if !strings.Contains(err.Error(), tc.missing) {
					t.Fatalf("expected error to mention %q, got: %v", tc.missing, err)
				}
			})
		}
	})
}

func TestFriendLANPayloadWrongRoleRejected(t *testing.T) {
	t.Run("mynet-agent swapped mynetd and mynet binaries", func(t *testing.T) {
		dir := t.TempDir()
		// Put mynet markers into mynetd and mynetd markers into mynet.
		writeTestBinary(t, dir, "mynetd", []byte("#fl1p: friend-lan.applied"))
		writeTestBinary(t, dir, "mynet", []byte("friend-lan.ready /api/v1/node/friend-lan"))
		err := checkFriendLANPayload("mynet-agent", "linux", dir)
		if err == nil {
			t.Fatal("expected error when mynetd and mynet roles are swapped")
		}
		if !strings.Contains(err.Error(), "bin/mynetd") {
			t.Fatalf("expected error to reference bin/mynetd, got: %v", err)
		}
	})

	t.Run("gnb payload passed as mynet-agent", func(t *testing.T) {
		payload := makeValidGNBPayload(t, "openwrt")
		if err := checkFriendLANPayload("mynet-agent", "openwrt", payload); err == nil {
			t.Fatal("expected error when gnb payload is checked as mynet-agent")
		}
	})

	t.Run("mynet-agent payload passed as gnb", func(t *testing.T) {
		payload := makeValidAgentPayload(t, "linux")
		if err := checkFriendLANPayload("gnb", "linux", payload); err == nil {
			t.Fatal("expected error when mynet-agent payload is checked as gnb")
		}
	})

	t.Run("windows without exe suffix rejected", func(t *testing.T) {
		payload := makeValidGNBPayload(t, "linux")
		if err := checkFriendLANPayload("gnb", "windows", payload); err == nil {
			t.Fatal("expected error when windows payload lacks .exe binary")
		}
	})
}

func TestFriendLANPayloadRejectsSymlinksAndNonRegular(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on windows")
	}

	t.Run("symlinked payload directory", func(t *testing.T) {
		realPayload := makeValidGNBPayload(t, "linux")
		linkPayload := filepath.Join(t.TempDir(), "payload-link")
		if err := os.Symlink(realPayload, linkPayload); err != nil {
			t.Fatalf("symlink payload: %v", err)
		}
		err := checkFriendLANPayload("gnb", "linux", linkPayload)
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink error for payload dir, got: %v", err)
		}
	})

	t.Run("symlinked bin directory", func(t *testing.T) {
		realPayload := makeValidGNBPayload(t, "linux")
		stage := t.TempDir()
		if err := os.Symlink(filepath.Join(realPayload, "bin"), filepath.Join(stage, "bin")); err != nil {
			t.Fatalf("symlink bin: %v", err)
		}
		err := checkFriendLANPayload("gnb", "linux", stage)
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink error for bin dir, got: %v", err)
		}
	})

	t.Run("symlinked binary file", func(t *testing.T) {
		external := filepath.Join(t.TempDir(), "real-gnb")
		if err := os.WriteFile(external, []byte("friend-lan.ready #fl1p: friend-lan.lease"), 0o755); err != nil {
			t.Fatalf("write external: %v", err)
		}
		stage := t.TempDir()
		binDir := filepath.Join(stage, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatalf("mkdir bin: %v", err)
		}
		if err := os.Symlink(external, filepath.Join(binDir, "gnb")); err != nil {
			t.Fatalf("symlink gnb: %v", err)
		}
		err := checkFriendLANPayload("gnb", "linux", stage)
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink error for binary, got: %v", err)
		}
	})

	t.Run("binary path is a directory", func(t *testing.T) {
		stage := t.TempDir()
		if err := os.MkdirAll(filepath.Join(stage, "bin", "gnb"), 0o755); err != nil {
			t.Fatalf("mkdir bin/gnb: %v", err)
		}
		err := checkFriendLANPayload("gnb", "linux", stage)
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("expected regular file error, got: %v", err)
		}
	})
}

func TestFriendLANPayloadBoundedReadAndChunkBoundary(t *testing.T) {
	t.Run("marker spanning chunk boundary", func(t *testing.T) {
		oldChunk := friendLANReadChunkSize
		friendLANReadChunkSize = 24
		t.Cleanup(func() { friendLANReadChunkSize = oldChunk })

		dir := t.TempDir()
		// Place markers so they cross 24-byte chunk boundaries.
		mynetd := append(bytes.Repeat([]byte{'A'}, 18), []byte("friend-lan.ready")...)
		mynetd = append(mynetd, bytes.Repeat([]byte{'B'}, 15)...)
		mynetd = append(mynetd, []byte("/api/v1/node/friend-lan")...)
		mynet := append(bytes.Repeat([]byte{'C'}, 21), []byte("#fl1p:")...)
		mynet = append(mynet, bytes.Repeat([]byte{'D'}, 19)...)
		mynet = append(mynet, []byte("friend-lan.applied")...)

		writeTestBinary(t, dir, "mynetd", mynetd)
		writeTestBinary(t, dir, "mynet", mynet)

		if err := checkFriendLANPayload("mynet-agent", "linux", dir); err != nil {
			t.Fatalf("expected markers across chunk boundary to match, got: %v", err)
		}
	})

	t.Run("binary exceeding bounded read limit rejected", func(t *testing.T) {
		oldMax := friendLANMaxBinaryBytes
		friendLANMaxBinaryBytes = 64
		t.Cleanup(func() { friendLANMaxBinaryBytes = oldMax })

		dir := t.TempDir()
		oversized := append(bytes.Repeat([]byte{'X'}, 80), []byte("friend-lan.ready #fl1p: friend-lan.lease")...)
		writeTestBinary(t, dir, "gnb", oversized)

		err := checkFriendLANPayload("gnb", "linux", dir)
		if err == nil || !strings.Contains(err.Error(), "exceeds bounded read limit") {
			t.Fatalf("expected bounded read limit error, got: %v", err)
		}
	})
}

func TestFriendLANPackRejectsOldDriverBeforeSigning(t *testing.T) {
	for _, target := range []string{"linux", "openwrt", "darwin", "windows"} {
		t.Run(target, func(t *testing.T) {
			d := t.TempDir()
			name := "gnb"
			if target == "windows" {
				name += ".exe"
			}
			writeTestBinary(t, d, name, []byte("friend-lan.ready #fl1p: friend-lan.lease"))
			spec := upgrade.PackageBuildSpecV2{Package: "gnb", Version: "1.7.0-beta-rc.2", Target: upgrade.PackageTargetV2{OS: target, Arch: "amd64"}}
			out := filepath.Join(d, "out")
			err := pack(spec, d, out, "beta", "", "", "", "", false)
			if err == nil || !strings.Contains(err.Error(), "#fl1end:") {
				t.Fatalf("expected incomplete policy parser failure, got %v", err)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("unexpected signing output: %v", err)
			}
		})
	}
}
