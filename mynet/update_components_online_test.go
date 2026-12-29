package mynet

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Only service management is simulated. The planner, HTTP downloads, signatures,
// transaction journal, active generation and updater entry all use production code.
type onlineComponentsRuntime struct{ failOnce bool }

func (*onlineComponentsRuntime) Running([]string) ([]string, error)             { return []string{"mynetd"}, nil }
func (*onlineComponentsRuntime) Stop([]string) error                            { return nil }
func (*onlineComponentsRuntime) Preflight(upgrade.GenerationV2, []string) error { return nil }
func (r *onlineComponentsRuntime) StartAndCheck(_ upgrade.GenerationV2, _ []string) error {
	if r.failOnce {
		r.failOnce = false
		return errors.New("injected health failure")
	}
	return nil
}

func TestOnlineComponentsAfterUpdaterBootstrap(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	root := t.TempDir()
	t.Setenv("MYNET_INSTALL_ROOT", root)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, key, err := upgrade.GenerateKeyPair()
	check(err)
	saved := upgrade.TrustedReleasePublicKeys
	upgrade.TrustedReleasePublicKeys = []string{pub}
	t.Cleanup(func() { upgrade.TrustedReleasePublicKeys = saved })
	target := upgrade.HostTargetV2()
	runtime := &onlineComponentsRuntime{}
	executor := upgrade.ExecutorV2{Root: root, State: utils.StateDir(), Target: target, Keys: []string{pub}, Runtime: runtime}
	suffix := ""
	if target.OS == "windows" {
		suffix = ".exe"
	}
	files := map[string][]byte{}
	now := time.Now().UTC().Truncate(time.Second)
	build := func(name, version, file string, publish bool) string {
		t.Helper()
		payload := t.TempDir()
		if strings.HasPrefix(file, "bin/") {
			file += suffix
		}
		path := filepath.Join(payload, file)
		check(os.MkdirAll(filepath.Dir(path), 0755))
		check(os.WriteFile(path, []byte(version), 0644))
		spec := upgrade.PackageBuildSpecV2{
			Package: name, Version: version, BuildID: name + "-" + version, GitCommit: strings.Repeat("a", 40), Target: target,
			Install: upgrade.InstallDirectiveV2{MinUpdaterVersion: "1.1.6", Restart: []string{}},
		}
		if name == "mynet-gui" {
			spec.Target = upgrade.PackageTargetV2{OS: "any", Arch: "all", PlatformIndependent: true}
		}
		if name == "mynet-gui" || name == "utc-client" {
			spec.Install.MinUpdaterVersion = "1.1.7"
		}
		archive := filepath.Join(t.TempDir(), "pkg.tgz")
		built, err := upgrade.BuildSignedPackageV2(payload, archive, spec, priv)
		check(err)
		data, err := os.ReadFile(archive)
		check(err)
		sig, err := upgrade.SignFileBytes(priv, data)
		check(err)
		check(os.WriteFile(archive+".sig", []byte(sig), 0600))
		if publish {
			url := "/d/" + name + "/builds/" + spec.BuildID + "/pkg.tgz"
			files[url] = data
			files[url+".sig"] = []byte(sig)
			m := built.Manifest
			candidate := upgrade.CandidateV2{Version: version, BuildID: m.BuildID, Channel: "beta", Target: m.Target,
				Install: m.Install, Requires: m.Requires, Provides: m.Provides, URL: url, SignatureRef: url + ".sig",
				Size: built.ArchiveSize, SHA256: built.ArchiveSHA256, ManifestSHA256: built.ManifestSHA256}
			raw, err := json.Marshal(map[string]any{
				"schema": 2, "channel": "beta", "package": name, "sequence": 1, "key_id": key,
				"issued_at": now.Add(-time.Hour), "expires_at": now.Add(time.Hour),
				"candidates": []upgrade.CandidateV2{candidate}, "revocations": map[string][]string{"keys": {}, "artifacts": {}},
			})
			check(err)
			signature, err := upgrade.SignRawV2(priv, upgrade.DomainPackageIndexV2, raw)
			check(err)
			index := "/d/v2/" + name + "/manifest.json"
			files[index] = raw
			files[index+".sig"] = []byte(signature)
		}
		return archive
	}
	initial, err := executor.Apply([]string{
		build("mynet-updater", "1.1.6", "bin/mynet-updater", false),
		build("mynet-agent", "0.5.0-rc.24", "bin/mynet", true),
		build("gnb", "1.7.0-beta-rc.1", "bin/gnb", true),
	}, nil, nil, "seed")
	check(err)
	build("mynet-updater", "1.1.7", "bin/mynet-updater", true)
	build("mynet-gui", "2.2.1-beta", "gui/index.html", true)
	build("utc-client", "1.3.0-rc.18", "bin/utcd", true)
	var tamper atomic.Bool
	var optionalRequests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		data, ok := files[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.Contains(path, "/mynet-gui/") || strings.Contains(path, "/utc-client/") {
			optionalRequests.Add(1)
		}
		if tamper.Load() && strings.HasPrefix(path, "/d/utc-client/") && strings.HasSuffix(path, "/pkg.tgz") {
			data = append([]byte(nil), data...)
			data[0] ^= 1
		}
		w.Write(data)
	}))
	defer srv.Close()
	t.Setenv("MYNET_APPS_INDEX", srv.URL)
	plan := func() upgrade.PlanV2 {
		t.Helper()
		p, err := BuildUpgradePlanV2(upgrade.PlanRequestV2{Channel: "beta"})
		check(err)
		if p.Health != "healthy" || p.Availability == "unknown" {
			t.Fatalf("invalid plan: %+v", p)
		}
		return p
	}
	run := func(p upgrade.PlanV2, key string) (upgrade.TransactionV2, error) {
		t.Helper()
		req := upgrade.ExecuteRequestV2{PlanID: p.ID, Channel: p.Channel, Generation: p.Generation, Confirmed: true, Key: key}
		check(upgrade.ValidateRunRequestV2(req))
		return RunOnlinePlanV2(executor, req)
	}
	active := func(id string, count int) upgrade.GenerationV2 {
		t.Helper()
		g, err := upgrade.LoadGenerationV2(root)
		check(err)
		if g.ID != id || len(g.Packages) != count || g.Packages["mynet-updater"].Version != "1.1.7" {
			t.Fatalf("unexpected active generation: %+v", g)
		}
		raw, err := os.ReadFile(filepath.Join(root, "bin", "mynet-updater"+suffix))
		check(err)
		if string(raw) != "1.1.7" {
			t.Fatalf("updater entry = %q", raw)
		}
		return g
	}
	first := plan()
	if first.Generation != initial.Next || first.Strategy != "components" || len(first.Changes) != 1 ||
		first.Changes[0].Package != "mynet-updater" || first.Changes[0].From != "1.1.6" || first.Changes[0].To != "1.1.7" {
		t.Fatalf("expected isolated bootstrap: %+v", first)
	}
	boot, err := run(first, "bootstrap")
	check(err)
	if boot.Phase != "COMMITTED" || optionalRequests.Load() != 0 {
		t.Fatalf("bootstrap phase %s, optional requests %d", boot.Phase, optionalRequests.Load())
	}
	active(boot.Next, 3)
	add := plan()
	if add.Generation != boot.Next || add.Strategy != "components" || len(add.Changes) != 2 ||
		add.Changes[0].Package != "mynet-gui" || add.Changes[1].Package != "utc-client" ||
		add.Changes[0].From != "" || add.Changes[1].From != "" {
		t.Fatalf("expected GUI and UTC first install: %+v", add)
	}
	tamper.Store(true)
	if _, err = run(add, "tampered"); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("tampered archive: %v", err)
	}
	tamper.Store(false)
	active(boot.Next, 3)
	runtime.failOnce = true
	failed, err := run(add, "failed-health")
	if err == nil || !strings.Contains(err.Error(), "injected health failure") || failed.Phase != "ROLLED_BACK" {
		t.Fatalf("rollback: %+v %v", failed, err)
	}
	active(boot.Next, 3)
	done, err := run(add, "confirmed")
	check(err)
	if done.Phase != "COMMITTED" {
		t.Fatalf("installation: %+v", done)
	}
	g := active(done.Next, 5)
	for _, c := range add.Changes {
		if g.Packages[c.Package].Version != c.To || g.Packages[c.Package].ArchiveSHA256 != c.SHA256 {
			t.Fatalf("unexpected receipt for %s", c.Package)
		}
	}
	if p := plan(); p.Availability != "current" || len(p.Changes) != 0 {
		t.Fatalf("post-install plan: %+v", p)
	}
	_, err = executor.Rollback(done.Next, "manual-rollback")
	check(err)
	active(boot.Next, 3)
}
