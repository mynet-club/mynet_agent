package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildSingleSignedPkgV2(t *testing.T, priv string, target PackageTargetV2, name, version string) string {
	t.Helper()
	spec := defaultAgentSpecPU02(target)
	spec.Package = name
	spec.Version = version
	spec.BuildID = "nat-" + name + "-" + strings.ReplaceAll(version, "+", "-")
	spec.Requires = map[string]map[string]any{}
	if name == "mynet-updater" {
		spec.Install.Restart = []string{}
	}
	payload := t.TempDir()
	bins := programsV2[name]
	if len(bins) == 0 {
		bins = []string{name}
	}
	content := map[string][]byte{}
	for _, bin := range bins {
		content["bin/"+bin] = []byte("#!/bin/sh\necho " + bin + " " + version + "\n")
	}
	writePayloadFilesPU02(t, payload, content)
	f := filepath.Join(t.TempDir(), name+".tgz")
	if _, err := BuildSignedPackageV2(payload, f, spec, priv); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignFileBytes(priv, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f+".sig", []byte(sig), 0600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestNativeBundlePreservesNewerCompatiblePackageAndBlocksDowngrade(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	target := PackageTargetV2{OS: "darwin", Arch: "arm64", Libc: "darwin"}
	root := t.TempDir()
	rt := &testRuntimeV2{}
	e := ExecutorV2{Root: root, State: t.TempDir(), Target: target, Keys: []string{pub}, Runtime: rt}

	// Initial install: agent 0.5.0, gnb 1.7.0 (newer hotfix already installed), updater 1.0.0.
	initial := []string{
		buildSingleSignedPkgV2(t, priv, target, "mynet-agent", "0.5.0"),
		buildSingleSignedPkgV2(t, priv, target, "gnb", "1.7.0"),
		buildSingleSignedPkgV2(t, priv, target, "mynet-updater", "1.0.0"),
	}
	if _, err := e.Apply(initial, nil, nil, "init-1"); err != nil {
		t.Fatalf("initial apply failed: %v", err)
	}

	// Native installer upgrades agent to 0.5.1, but bundles older gnb 1.6.9.
	// Newer compatible gnb 1.7.0 MUST be preserved while agent upgrades to 0.5.1.
	upgradeBundle := []string{
		buildSingleSignedPkgV2(t, priv, target, "mynet-agent", "0.5.1"),
		buildSingleSignedPkgV2(t, priv, target, "gnb", "1.6.9"),
		buildSingleSignedPkgV2(t, priv, target, "mynet-updater", "1.0.0"),
	}
	tx, err := e.ApplyNativeBundle(upgradeBundle, "native-1", NativeApplyOptionsV2{
		Edition:       "mynet",
		NativeVersion: "0.5.1",
	})
	if err != nil {
		t.Fatalf("ApplyNativeBundle failed: %v", err)
	}
	if tx.Phase != "COMMITTED" {
		t.Fatalf("expected COMMITTED, got %s", tx.Phase)
	}
	gen, err := LoadGenerationV2(root)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Packages["mynet-agent"].Version != "0.5.1" {
		t.Fatalf("expected agent upgraded to 0.5.1, got %s", gen.Packages["mynet-agent"].Version)
	}
	if gen.Packages["gnb"].Version != "1.7.0" {
		t.Fatalf("expected newer gnb 1.7.0 preserved, got %s", gen.Packages["gnb"].Version)
	}
	receipt, err := LoadInstallReceiptV2(root)
	if err != nil || receipt.InstallMode != "native-v2" || receipt.NativeVersion != "0.5.1" {
		t.Fatalf("unexpected native receipt: %+v err=%v", receipt, err)
	}

	// An older native installer (agent 0.5.0, gnb 1.6.9) MUST be blocked from downgrading.
	olderInstaller := []string{
		buildSingleSignedPkgV2(t, priv, target, "mynet-agent", "0.5.0"),
		buildSingleSignedPkgV2(t, priv, target, "gnb", "1.6.9"),
		buildSingleSignedPkgV2(t, priv, target, "mynet-updater", "1.0.0"),
	}
	if _, err := e.ApplyNativeBundle(olderInstaller, "native-downgrade", NativeApplyOptionsV2{RejectOlder: true}); err == nil || !strings.Contains(err.Error(), "downgrade blocked") {
		t.Fatal("expected older native installer downgrade to be blocked")
	}
	afterBlocked, err := LoadGenerationV2(root)
	if err != nil {
		t.Fatal(err)
	}
	if afterBlocked.Packages["mynet-agent"].Version != "0.5.1" || afterBlocked.Packages["gnb"].Version != "1.7.0" {
		t.Fatalf("blocked downgrade altered active generation: %+v", afterBlocked.Packages)
	}
	// Verify <root>/current link tracks the active generation and switches back on rollback.
	curTarget, err := os.Readlink(filepath.Join(root, "current"))
	if err != nil {
		t.Fatalf("expected current symlink after ApplyNativeBundle: %v", err)
	}
	if curTarget != filepath.Join("generations", gen.ID) {
		t.Fatalf("current symlink=%q want %q", curTarget, filepath.Join("generations", gen.ID))
	}
	rbTx, err := e.Rollback(gen.ID, "native-rb-1")
	if err != nil || rbTx.Phase != "COMMITTED" {
		t.Fatalf("rollback failed: tx=%+v err=%v", rbTx, err)
	}
	rbGen, err := LoadGenerationV2(root)
	if err != nil {
		t.Fatal(err)
	}
	rbTarget, err := os.Readlink(filepath.Join(root, "current"))
	if err != nil || rbTarget != filepath.Join("generations", rbGen.ID) {
		t.Fatalf("current symlink after rollback=%q err=%v want %q", rbTarget, err, filepath.Join("generations", rbGen.ID))
	}
}

func TestNativePreserveAndOnlineReceiptV2(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	target := PackageTargetV2{OS: "darwin", Arch: "arm64", Libc: "darwin"}
	e := ExecutorV2{Root: t.TempDir(), State: t.TempDir(), Target: target, Keys: []string{pub}, Runtime: &testRuntimeV2{}}
	pkg := func(name, version string) string { return buildSingleSignedPkgV2(t, priv, target, name, version) }
	initial := []string{pkg("mynet-agent", "0.5.0"), pkg("gnb", "1.7.0"), pkg("mynet-updater", "1.0.0")}
	if _, err := e.ApplyNativeBundle(initial, "initial", NativeApplyOptionsV2{NativeVersion: "v0.5.0"}); err != nil {
		t.Fatal(err)
	}
	before, err := LoadInstallReceiptV2(e.Root)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := e.Apply([]string{pkg("mynet-agent", "0.5.1")}, nil, nil, "online")
	if err != nil || tx.Phase != "COMMITTED" {
		t.Fatalf("online apply: %+v %v", tx, err)
	}
	active, err := LoadGenerationV2(e.Root)
	if err != nil {
		t.Fatal(err)
	}
	r, err := LoadInstallReceiptV2(e.Root)
	if err != nil || r.Generation != active.ID || active.ID != tx.Next || r.EffectiveVersion != "0.5.1" || r.NativeVersion != "v0.5.0" || r.Owner != before.Owner || !r.UpdatedAt.After(before.UpdatedAt) {
		t.Fatalf("receipt %+v, active %+v, err %v", r, active, err)
	}
	older := []string{pkg("gnb", "1.6.9")}
	for _, key := range []string{"preserve", "preserve", "repeat"} {
		tx, err := e.ApplyNativeBundle(older, key, NativeApplyOptionsV2{NativeVersion: "v0.4.0"})
		if err != nil || tx.Phase != "COMMITTED" || tx.Next != active.ID || tx.Old != active.ID || tx.Reason != "preserved newer installed packages [gnb]; no downgrade applied" {
			t.Fatalf("preserve: %+v %v", tx, err)
		}
		got, err := LoadGenerationV2(e.Root)
		if err != nil || got.ID != active.ID || got.Packages["gnb"].Version != "1.7.0" {
			t.Fatalf("active changed: %+v %v", got, err)
		}
		receipt, err := LoadInstallReceiptV2(e.Root)
		if err != nil || receipt.NativeVersion != r.NativeVersion || !receipt.UpdatedAt.Equal(r.UpdatedAt) {
			t.Fatalf("receipt changed: %+v %v", receipt, err)
		}
	}
	manifest := filepath.Join(ReleaseDirV2(e.Root, "gnb", active.Packages["gnb"].BuildID), PackageManifestFilenameV2)
	if err := os.Remove(manifest); err != nil {
		t.Fatal(err)
	}
	if tx, err := e.ApplyNativeBundle(older, "corrupt", NativeApplyOptionsV2{}); err == nil || !errors.Is(err, os.ErrNotExist) || tx.Phase != "FAILED" {
		t.Fatalf("corrupt preserve: %+v %v", tx, err)
	}
}

func TestRC35NativeAndOnlinePreserveHigherAndEqualBuilds(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	target := PackageTargetV2{OS: "darwin", Arch: "arm64", Libc: "darwin"}
	e := ExecutorV2{Root: t.TempDir(), State: t.TempDir(), Target: target, Keys: []string{pub}, Runtime: &testRuntimeV2{}}
	build := func(n, v string) string { return buildSingleSignedPkgV2(t, priv, target, n, v) }
	old := []string{build("mynet-agent", "0.5.0-rc.34"), build("gnb", "1.7.0-beta-rc.2")}
	current := []string{build("mynet-agent", "0.5.0-rc.35"), build("gnb", "1.7.0-beta-rc.4")}
	opts := NativeApplyOptionsV2{Edition: "mynet", NativeVersion: "0.5.0-rc.35"}
	if _, err = e.ApplyNativeBundle(current, "clean", opts); err != nil {
		t.Fatal(err)
	}
	before, err := LoadGenerationV2(e.Root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.Apply(old, nil, nil, "old-online"); err == nil {
		t.Fatal("online downgrade accepted")
	}
	if _, err = e.ApplyNativeBundle(old, "old-native", NativeApplyOptionsV2{NativeVersion: "0.5.0-rc.34"}); err != nil {
		t.Fatal(err)
	}
	same := buildSingleSignedPkgV2(t, priv, target, "mynet-agent", "0.5.0-rc.35+other")
	if _, err = e.ApplyNativeBundle([]string{same}, "same-native", opts); err != nil {
		t.Fatal(err)
	}
	after, err := LoadGenerationV2(e.Root)
	if err != nil || after.ID != before.ID {
		t.Fatalf("changed active generation: %v %v", after, err)
	}
}

func TestRC35RequiresJointFriendLANUpgrade(t *testing.T) {
	target := PackageTargetV2{OS: "darwin", Arch: "arm64", Libc: "darwin"}
	g := PackageManifestV2{Package: "gnb", Version: "1.7.0-beta-rc.2", Provides: map[string]ProvidedInterfaceV2{"gnb_proto": {Version: "1.7.0", Features: []string{"p2_proxy"}}}}
	a := PackageManifestV2{Package: "mynet-agent", Version: "0.5.0-rc.34"}
	c := CandidateV2{BuildID: "agent-rc35", Version: "0.5.0-rc.35", Target: target, Channel: "beta", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{"mynetd"}}, Requires: map[string]map[string]any{"gnb": {"gnb_proto": map[string]any{"range": ">=1.7.0,<2.0.0", "features": []string{"p2_proxy", "friend_lan"}}}}}
	in := PlanInputV2{Request: PlanRequestV2{Package: "mynet-agent", Channel: "beta"}, Target: target, UpdaterVersion: "1.1.8", IndexAvailable: true, Installed: map[string]InstalledPackageV2{"gnb": {Version: g.Version, Manifest: &g}, "mynet-agent": {Version: a.Version, Manifest: &a}}, Candidates: map[string][]CandidateV2{"mynet-agent": {c}}}
	if p := PlanUpgradeV2(in); len(p.Changes) != 0 || p.Strategy != "blocked" {
		t.Fatalf("old driver accepted: %+v", p)
	}
	in.Candidates["gnb"] = []CandidateV2{{BuildID: "gnb-rc4", Version: "1.7.0-beta-rc.4", Target: target, Channel: "beta", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{"gnb"}}, Provides: map[string]ProvidedInterfaceV2{"gnb_proto": {Version: "1.7.0", Features: []string{"p2_proxy", "friend_lan"}}}}}
	if p := PlanUpgradeV2(in); len(p.Changes) != 2 || p.Strategy != "components" {
		t.Fatalf("missing joint upgrade: %+v", p)
	}
}
