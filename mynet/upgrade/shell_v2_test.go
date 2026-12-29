package upgrade

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestShellPlanRequiresBothCapabilities(t *testing.T) {
	for _, name := range []string{"mynet-desktop", "mynet-tray"} {
		for _, platform := range []string{"darwin", "windows"} {
			in := additionPlanInput()
			in.InstallMode = "native-v2"
			in.Target = PackageTargetV2{OS: platform, Arch: "amd64", Libc: map[string]string{"windows": "msvc", "darwin": "darwin"}[platform]}
			in.Request.Package = name
			in.Installed[name] = InstalledPackageV2{Version: "0.5.0-rc.23", Manifest: &PackageManifestV2{Package: name, Version: "0.5.0-rc.23"}}
			c := CandidateV2{Version: "0.5.0-rc.24", Channel: "beta", Target: in.Target, BuildID: "shell", Install: InstallDirectiveV2{MinUpdaterVersion: "1.1.8"}}
			in.Candidates = map[string][]CandidateV2{name: {c}}
			check := func(want int) {
				t.Helper()
				p := PlanUpgradeV2(in)
				if len(p.Changes) != want {
					t.Fatalf("%s %s: %+v", platform, name, p)
				}
			}
			check(0)
			in.Installed["mynet-agent"].Manifest.Provides["localapi"] = ProvidedInterfaceV2{Version: "1.5.0", Features: []string{"shell_update"}}
			check(1)
			in.UpdaterVersion = "1.1.7"
			check(0)
			in.UpdaterVersion = "1.1.8"
			in.Candidates[name][0].Install.MinUpdaterVersion = "1.0.0"
			check(0)
			in.Candidates[name][0] = c
			in.InstallMode = "legacy"
			check(0)
		}
	}
}

func TestShellSwapRecovery(t *testing.T) {
	for _, interrupt := range []bool{false, true} {
		dir := t.TempDir()
		s := shellSwap{live: filepath.Join(dir, "live"), backup: filepath.Join(dir, "old"), stage: filepath.Join(dir, "stage")}
		if err := os.WriteFile(s.live, []byte("old"), 0755); err != nil {
			t.Fatal(err)
		}
		if !interrupt {
			if err := os.WriteFile(s.stage, []byte("new"), 0755); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.swap(); (err != nil) != interrupt {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if err := s.undo(); err != nil {
				t.Fatal(err)
			}
		}
		b, err := os.ReadFile(s.live)
		if err != nil || string(b) != "old" {
			t.Fatal("lost previous shell")
		}
	}
}
func TestShellPayloadRejectsTampering(t *testing.T) {
	for _, platform := range []string{"darwin", "windows"} {
		for _, product := range []string{"mynet-tray", "mynet-desktop"} {
			dir := t.TempDir()
			m := PackageManifestV2{Package: product, BuildID: "b", Version: "1.0.0", Target: PackageTargetV2{OS: platform}, Install: InstallDirectiveV2{MinUpdaterVersion: "1.1.8"}, Files: map[string]string{"meta/shell-identity.json": "meta"}}
			for key := range shellFiles(platform, product) {
				f := filepath.Join(dir, "shell", key)
				if err := putAtomicV2(f, []byte(key), 0644); err != nil {
					t.Fatal(err)
				}
				m.Files["shell/"+key], _ = fileSHA256Hex(f)
			}
			b, _ := json.Marshal(m)
			if err := os.WriteFile(filepath.Join(dir, "MANIFEST.json"), b, 0644); err != nil {
				t.Fatal(err)
			}
			run := func() error {
				return materializeShell(dir, filepath.Join(dir, "stage"), platform, product, ReleaseV2{BuildID: "b", Version: "1.0.0"})
			}
			if err := run(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "shell", "binary"), []byte("bad"), 0644); err != nil {
				t.Fatal(err)
			}
			if run() == nil {
				t.Fatal("accepted changed payload")
			}
		}
	}
}
