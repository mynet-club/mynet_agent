//go:build windows

package upgrade

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"testing"
)

// Keep the previous DLL open without FILE_SHARE_DELETE while switching the
// service path. No test service, adapter or machine-wide configuration is used.
func TestWindowsGenerationWithLockedDLL(t *testing.T) {
	root := filepath.Join(t.TempDir(), "MyNet Test")
	for _, id := range []string{"original", "candidate"} {
		release := filepath.Join(root, "packages", "gnb", id)
		if err := os.MkdirAll(filepath.Join(release, "bin"), 0755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"gnb.exe", "wintun.dll"} {
			if err := os.WriteFile(filepath.Join(release, "bin", name), []byte(id), 0644); err != nil {
				t.Fatal(err)
			}
		}
		if err := installEntryV2(root, id, "gnb", filepath.Join(release, "bin", "gnb.exe")); err != nil {
			t.Fatal(err)
		}
		if err := stageExtraPackageAssetsV2(root, id, "gnb", release); err != nil {
			t.Fatal(err)
		}
	}
	for i, id := range []string{"original", "candidate", "original"} {
		if i == 2 {
			release := filepath.Join(root, "packages", "gnb", id)
			if err := installEntryV2(root, id, "gnb", filepath.Join(release, "bin", "gnb.exe")); err != nil {
				t.Fatal(err)
			}
			if err := stageExtraPackageAssetsV2(root, id, "gnb", release); err != nil {
				t.Fatal(err)
			}
		}
		if err := syncActiveLinkV2(root, id); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"gnb.exe", "wintun.dll"} {
			path := filepath.Join(root, "current", "bin", name)
			data, err := os.ReadFile(path)
			if err != nil || string(data) != id {
				t.Fatalf("%s resolved %q, want %s (%v)", name, data, id, err)
			}
			if i == 0 {
				ptr, err := windows.UTF16PtrFromString(path)
				if err != nil {
					t.Fatal(err)
				}
				handle, err := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer windows.CloseHandle(handle)
			}
		}
	}
}
