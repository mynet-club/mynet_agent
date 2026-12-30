package mynet

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func TestPlanHostShellOwnership(t *testing.T) {
	for _, tc := range []struct{ receipt, want string }{
		{`{"install_mode":"native-v2","owner":"native-installer","edition":"mynet"}`, "mynet-desktop"},
		{`{"install_mode":"native-v2","owner":"native-installer","edition":"mynet-lite"}`, "mynet-tray"},
		{`{"install_mode":"native-v2","owner":"other","edition":"mynet"}`, ""},
		{`{"install_mode":"legacy","owner":"native-installer","edition":"mynet"}`, ""},
		{`{"install_mode":"native-v2","owner":"native-installer","edition":"unknown"}`, ""},
		{`{"install_mode":"native-v2","owner":"native-installer","edition":"mynet","schema":false}`, ""},
		{"", ""},
	} {
		root := t.TempDir()
		if tc.receipt != "" {
			if err := os.WriteFile(filepath.Join(root, "receipt.json"), []byte(tc.receipt), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, got := resolvePlanHostContext(root, "windows", true); got != tc.want {
			t.Errorf("receipt %s: got %q, want %q", tc.receipt, got, tc.want)
		}
	}
}

func TestPU13RealPlanRecalculation(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	root := t.TempDir()
	t.Setenv("MYNET_INSTALL_ROOT", root)
	pub, seed, key, err := upgrade.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keys := upgrade.TrustedReleasePublicKeys
	upgrade.TrustedReleasePublicKeys = []string{pub}
	t.Cleanup(func() { upgrade.TrustedReleasePublicKeys = keys })
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	target := upgrade.HostTargetV2()
	generation := upgrade.GenerationV2{ID: "generation-1", Packages: map[string]upgrade.ReleaseV2{}}
	for _, name := range []string{"mynet-updater", "mynet-agent"} {
		build := name + "-first"
		dir := upgrade.ReleaseDirV2(root, name, build)
		write(filepath.Join(dir, "bin", name), []byte("version-one"))
		_, raw, err := upgrade.GeneratePackageManifestV2(dir, upgrade.PackageBuildSpecV2{Package: name, BuildID: build, GitCommit: strings.Repeat("a", 40), Version: "1.0.0", Target: target, Install: upgrade.InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{}}})
		if err != nil {
			t.Fatal(err)
		}
		sig, err := upgrade.SignPackageManifestV2(seed, raw)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(dir, "MANIFEST.json"), raw)
		write(filepath.Join(dir, "MANIFEST.json.sig"), []byte(sig))
		generation.Packages[name] = upgrade.ReleaseV2{BuildID: build, Version: "1.0.0", ArchiveSHA256: strings.Repeat("a", 64), ManifestSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Signer: key}
	}
	raw, err := json.Marshal(generation)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(root, "generations", generation.ID+".json"), raw)
	write(filepath.Join(root, "active"), []byte(generation.ID))
	files := map[string][]byte{}
	now := time.Now().UTC().Truncate(time.Second)
	for _, name := range []string{"mynet-agent", "mynet-updater"} {
		c := upgrade.CandidateV2{Version: "2.0.0", BuildID: "candidate-" + name, Channel: "stable", Target: target, Install: upgrade.InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{}}, SHA256: strings.Repeat("b", 64), ManifestSHA256: strings.Repeat("c", 64)}
		raw, err := json.Marshal(map[string]any{"schema": 2, "package": name, "channel": "stable", "sequence": 1, "key_id": key, "issued_at": now.Add(-time.Hour), "expires_at": now.Add(time.Hour), "candidates": []upgrade.CandidateV2{c}, "revocations": map[string][]string{"keys": {}, "artifacts": {}}})
		if err != nil {
			t.Fatal(err)
		}
		sig, err := upgrade.SignRawV2(seed, upgrade.DomainPackageIndexV2, raw)
		if err != nil {
			t.Fatal(err)
		}
		path := "/d/v2/" + name + "/manifest.json"
		files[path] = raw
		files[path+".sig"] = []byte(sig)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(raw)
	}))
	defer server.Close()
	t.Setenv("MYNET_APPS_INDEX", server.URL)
	req := upgrade.PlanRequestV2{Package: "mynet-agent", Channel: "stable"}
	p, s, err := PrepareUpgradePlanV2(req)
	if err != nil || p.Health != "healthy" || p.Strategy != "components" || len(p.Changes) != 1 || p.Changes[0].To != "2.0.0" {
		t.Fatalf("unexpected %+v %v", p, err)
	}
	if p.TargetOS != target.OS || p.InstallRoot != root || p.InstallMode == "" || p.CLIPath == "" {
		t.Fatalf("expected target host metadata in plan, got target_os=%q install_mode=%q install_root=%q cli_path=%q", p.TargetOS, p.InstallMode, p.InstallRoot, p.CLIPath)
	}
	if err = s.CheckCurrent(utils.StateDir()); err != nil {
		t.Fatal(err)
	}
	again, err := BuildUpgradePlanV2(req)
	if err != nil || again.ID != p.ID {
		t.Fatalf("plan mismatch %q %q %v", p.ID, again.ID, err)
	}
	server.Close()
	offline, err := BuildUpgradePlanV2(req)
	if err != nil || offline.Availability != "unknown" || offline.Health != "healthy" {
		t.Fatalf("unexpected offline %+v %v", offline, err)
	}
}
