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
			in.ManagedShell = name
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

func TestShellPlanMixedGeneration(t *testing.T) {
	for _, platform := range []string{"windows", "darwin"} {
		for _, tc := range []struct{ edition, owned, other string }{
			{"mynet", "mynet-desktop", "mynet-tray"},
			{"mynet-lite", "mynet-tray", "mynet-desktop"},
		} {
			t.Run(platform+"/"+tc.edition, func(t *testing.T) {
				in := additionPlanInput()
				in.InstallMode = "native-v2"
				in.ManagedShell = (InstallReceiptV2{Owner: "native-installer", InstallMode: in.InstallMode, Edition: tc.edition}).ManagedShell()
				in.Target = PackageTargetV2{OS: platform, Arch: "amd64", Libc: map[string]string{"windows": "msvc", "darwin": "darwin"}[platform]}
				in.UpdaterVersion = "1.1.9"
				in.Candidates = map[string][]CandidateV2{}
				for _, name := range []string{"mynet-agent", "mynet-desktop", "mynet-tray"} {
					version := "0.5.0-rc.24.1"
					if name == "mynet-agent" {
						version = "0.5.0-rc.27"
					}
					m := &PackageManifestV2{Package: name, Version: version, BuildID: name + "-old"}
					in.Installed[name] = InstalledPackageV2{Version: version, Manifest: m}
					in.Candidates[name] = []CandidateV2{{Version: "0.5.0-rc.28", BuildID: name + "-new", Channel: "beta", Target: in.Target, Install: InstallDirectiveV2{MinUpdaterVersion: "1.1.8"}}}
				}
				in.Installed["mynet-agent"].Manifest.Provides = map[string]ProvidedInterfaceV2{"localapi": {Version: "1.5.0", Features: []string{"shell_update"}}}
				p := PlanUpgradeV2(in)
				if p.Strategy != "components" || len(p.Changes) != 2 || p.Changes[0].Package != "mynet-agent" || p.Changes[1].Package != tc.owned {
					t.Fatalf("unexpected all-components plan: %+v", p)
				}
				in.Request.Package = tc.other
				if p := PlanUpgradeV2(in); p.Strategy != "blocked" || len(p.Changes) != 0 || len(p.Problems) == 0 {
					t.Fatalf("unowned shell was not blocked: %+v", p)
				}
				in.Request.Package = ""
				in.ManagedShell = ""
				if p := PlanUpgradeV2(in); len(p.Changes) != 1 || p.Changes[0].Package != "mynet-agent" {
					t.Fatalf("ambiguous shell ownership blocked core or guessed a shell: %+v", p)
				}
				in.ManagedShell = tc.owned
				delete(in.Candidates, "mynet-agent")
				delete(in.Candidates, tc.owned)
				if p := PlanUpgradeV2(in); p.Availability != "current" || len(p.Changes) != 0 {
					t.Fatalf("stale shell produced a false update: %+v", p)
				}
			})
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

func TestShellPayloadSupportsOptionalDarwinSealedFilesAndRejectsUnknown(t *testing.T) {
	dir := t.TempDir()
	m := PackageManifestV2{
		Package: "mynet-desktop",
		BuildID: "b",
		Version: "1.0.0",
		Target:  PackageTargetV2{OS: "darwin"},
		Install: InstallDirectiveV2{MinUpdaterVersion: "1.1.8"},
		Files:   map[string]string{"meta/shell-identity.json": "meta"},
	}
	for key := range shellFiles("darwin", "mynet-desktop") {
		f := filepath.Join(dir, "shell", key)
		if err := putAtomicV2(f, []byte(key), 0644); err != nil {
			t.Fatal(err)
		}
		m.Files["shell/"+key], _ = fileSHA256Hex(f)
	}
	for key := range optionalShellFiles("darwin", "mynet-desktop") {
		f := filepath.Join(dir, "shell", key)
		if err := putAtomicV2(f, []byte("opt-"+key), 0644); err != nil {
			t.Fatal(err)
		}
		m.Files["shell/"+key], _ = fileSHA256Hex(f)
	}
	b, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, "MANIFEST.json"), b, 0644); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(dir, "stage")
	if err := materializeShell(dir, stage, "darwin", "mynet-desktop", ReleaseV2{BuildID: "b", Version: "1.0.0"}); err != nil {
		t.Fatalf("optional darwin files rejected: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stage, "Contents/Resources/Assets.car")); err != nil {
		t.Fatalf("missing Assets.car: %v", err)
	}
	info, err := os.Stat(filepath.Join(stage, "Contents/MacOS/mynet-xfer-panel"))
	if err != nil {
		t.Fatalf("missing mynet-xfer-panel: %v", err)
	}
	if info.Mode().Perm()&0111 == 0 {
		t.Fatalf("mynet-xfer-panel must be executable, got %o", info.Mode().Perm())
	}

	// Reject unknown extra file in shell/.
	f := filepath.Join(dir, "shell", "evil")
	if err := putAtomicV2(f, []byte("evil"), 0644); err != nil {
		t.Fatal(err)
	}
	m.Files["shell/evil"], _ = fileSHA256Hex(f)
	b, _ = json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, "MANIFEST.json"), b, 0644); err != nil {
		t.Fatal(err)
	}
	if err := materializeShell(dir, filepath.Join(dir, "stage-evil"), "darwin", "mynet-desktop", ReleaseV2{BuildID: "b", Version: "1.0.0"}); err == nil {
		t.Fatal("accepted unknown shell file")
	}
}
