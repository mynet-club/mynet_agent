package upgrade

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func additionPlanInput() PlanInputV2 {
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	in := PlanInputV2{Request: PlanRequestV2{Channel: "beta"}, Generation: "current",
		Installed: map[string]InstalledPackageV2{}, UpdaterVersion: UpdaterVersionV2, IndexAvailable: true,
		Target: target, Candidates: map[string][]CandidateV2{}}
	for _, name := range []string{"mynet-agent", "gnb", "mynet-updater"} {
		m := &PackageManifestV2{Package: name, Version: "1.0.0"}
		if name == "mynet-updater" {
			m.Version = UpdaterVersionV2
		}
		in.Installed[name] = InstalledPackageV2{Version: m.Version, Manifest: m}
	}
	in.Installed["mynet-agent"].Manifest.Provides = map[string]ProvidedInterfaceV2{"localapi": {Version: "1.5.0"}}
	in.Installed["mynet-agent"].Manifest.Requires = map[string]map[string]any{"utc-client": {"optional": true, "utc_proto": map[string]any{"range": ">=2.0.0,<3.0.0"}}}
	fresh := func(name string) CandidateV2 {
		return CandidateV2{Channel: "beta", Version: "1.2.0", BuildID: name + "-new", Target: target, Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"}}
	}
	gui := fresh("gui")
	gui.Target = PackageTargetV2{OS: "any", Arch: "all", PlatformIndependent: true}
	gui.Requires = map[string]map[string]any{"mynet-agent": {"localapi": map[string]any{"range": ">=1.5.0,<2.0.0"}}}
	utc := fresh("utc")
	utc.Provides = map[string]ProvidedInterfaceV2{"utc_proto": {Version: "2.0.0"}}
	in.Candidates["mynet-gui"] = []CandidateV2{gui}
	in.Candidates["utc-client"] = []CandidateV2{utc}
	return in
}

func TestOnlineFirstInstallScopeAndDependencies(t *testing.T) {
	in := additionPlanInput()
	plan := PlanUpgradeV2(in)
	if plan.Strategy != "components" || len(plan.Changes) != 2 || !plan.RequiresConfirmation ||
		plan.Changes[0].Package != "mynet-gui" || plan.Changes[1].Package != "utc-client" ||
		plan.Changes[0].From != "" || plan.Changes[1].From != "" {
		t.Fatalf("all %+v", plan)
	}
	for _, name := range []string{"mynet-gui", "utc-client"} {
		in.Request.Package = name
		if p := PlanUpgradeV2(in); len(p.Changes) != 1 || p.Changes[0].Package != name {
			t.Fatalf("explicit %s: %+v", name, p)
		}
	}
	in.Request.Package = "utc-client"
	in.Candidates["utc-client"][0].Provides["utc_proto"] = ProvidedInterfaceV2{Version: "1.0.0"}
	if p := PlanUpgradeV2(in); p.Strategy != "blocked" || len(p.Changes) > 0 {
		t.Fatalf("incompatible optional provider: %+v", p)
	}
	in.Request.Package = "mynet-gui"
	in.Installed["mynet-agent"].Manifest.Provides["localapi"] = ProvidedInterfaceV2{Version: "1.4.0"}
	if p := PlanUpgradeV2(in); p.Strategy != "blocked" {
		t.Fatalf("incompatible consumer: %+v", p)
	}
	in.Candidates["mynet-agent"] = []CandidateV2{{Version: "1.1.0", Channel: "beta", Target: in.Target, BuildID: "agent-new", Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"}, Provides: map[string]ProvidedInterfaceV2{"localapi": {Version: "1.5.0"}}}}
	if p := PlanUpgradeV2(in); len(p.Changes) != 2 || p.Changes[0].Package != "mynet-agent" || p.Changes[1].Package != "mynet-gui" {
		t.Fatalf("coordinated addition: %+v", p)
	}
}

func TestOnlineFirstInstallBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*PlanInputV2)
	}{
		{"legacy", func(in *PlanInputV2) { in.Generation = "" }},
		{"before bootstrap", func(in *PlanInputV2) { in.UpdaterVersion = "1.1.6" }},
		{"missing core", func(in *PlanInputV2) { delete(in.Installed, "gnb") }},
		{"native shell", func(in *PlanInputV2) {
			in.Request.Package = "mynet-tray"
			in.Candidates["mynet-tray"] = in.Candidates["mynet-gui"]
		}},
		{"OpenWrt LuCI", func(in *PlanInputV2) {
			in.Target = PackageTargetV2{OS: "openwrt", Arch: "amd64", Libc: "musl", SDKSeries: "24.10"}
		}},
		{"empty index", func(in *PlanInputV2) { delete(in.Candidates, "mynet-gui") }},
		{"paused", func(in *PlanInputV2) { in.Candidates["mynet-gui"][0].Paused = true }},
		{"revoked", func(in *PlanInputV2) { in.Candidates["mynet-gui"][0].Revoked = true }},
		{"requires newer updater", func(in *PlanInputV2) { in.Candidates["mynet-gui"][0].Install.MinUpdaterVersion = "9.0.0" }},
		{"wrong target", func(in *PlanInputV2) {
			in.Request.Package = "utc-client"
			in.Candidates["utc-client"][0].Target.Arch = "arm64"
		}},
		{"platform independent UTC", func(in *PlanInputV2) {
			in.Request.Package = "utc-client"
			in.Candidates["utc-client"][0].Target = in.Candidates["mynet-gui"][0].Target
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := additionPlanInput()
			in.Request.Package = "mynet-gui"
			tc.change(&in)
			if p := PlanUpgradeV2(in); p.Strategy != "blocked" || len(p.Changes) != 0 {
				t.Fatalf("unexpected addition: %+v", p)
			}
		})
	}
}

func TestOnlineBootstrapPrecedesFirstInstall(t *testing.T) {
	in := additionPlanInput()
	in.UpdaterVersion = "1.1.6"
	in.Installed["mynet-updater"] = InstalledPackageV2{Version: in.UpdaterVersion, Manifest: &PackageManifestV2{Package: "mynet-updater", Version: in.UpdaterVersion}}
	in.Candidates["mynet-updater"] = []CandidateV2{{Version: UpdaterVersionV2, Channel: "beta", BuildID: "upd", Target: in.Target, Install: InstallDirectiveV2{MinUpdaterVersion: "1.0.0"}}}
	if p := PlanUpgradeV2(in); len(p.Changes) != 1 || p.Changes[0].Package != "mynet-updater" || p.Changes[0].To != UpdaterVersionV2 {
		t.Fatalf("bootstrap %+v", p)
	}
}

func TestOptionalIndexesMustBeAbsentOrTrusted(t *testing.T) {
	pub, seed, id, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	required := IndexScopeV2{Product: "mynet-agent", Channel: "beta"}
	optional := IndexScopeV2{Product: "utc-client", Channel: "beta"}
	body, err := json.Marshal(map[string]any{"schema": 2, "sequence": 1, "package": required.Product, "channel": "beta", "key_id": id, "candidates": []CandidateV2{}, "issued_at": now.Add(-time.Hour), "expires_at": now.Add(time.Hour), "revocations": map[string][]string{"keys": {}, "artifacts": {}}})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignRawV2(seed, DomainPackageIndexV2, body)
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{404, 500, 200} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "utc-client") {
				w.WriteHeader(code)
				_, _ = w.Write([]byte("invalid"))
				return
			}
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write([]byte(sig))
				return
			}
			_, _ = w.Write(body)
		}))
		snapshot, err := fetchSnapshot(server.URL, t.TempDir(), []IndexScopeV2{required}, []string{pub}, time.Now, optional)
		server.Close()
		if (err == nil) != (code == 404) || err == nil && (len(snapshot.pins) != 1 || snapshot.raw[required] == "" || snapshot.raw[optional] != "") {
			t.Fatalf("HTTP %d: pins=%d, err=%v", code, len(snapshot.pins), err)
		}
	}
}

func TestOnlineUTCServiceOwnership(t *testing.T) {
	before := GenerationV2{ID: "before"}
	after := GenerationV2{ID: "after", Packages: map[string]ReleaseV2{"utc-client": {Version: "1.3.0"}}}
	running := []string{"mynetd", "utcd", "utc-edge"}
	if _, err := serviceTransitionV2(before, after, running); err == nil {
		t.Fatal("running independent UTC must not be adopted")
	}
	if restart, err := serviceTransitionV2(before, after, running[:1]); err != nil || len(restart) != 1 || restart[0] != "mynetd" {
		t.Fatalf("inactive UTC unexpectedly enabled: %v %v", restart, err)
	}
	if restart, err := serviceTransitionV2(after, before, running); err != nil || len(restart) != 1 || restart[0] != "mynetd" || running[1] != "utcd" || running[2] != "utc-edge" {
		t.Fatalf("rollback restart list: %v %v %v", restart, running, err)
	}
}

func TestPlanIndexScopesV2(t *testing.T) {
	in := additionPlanInput()
	in.Installed["mynet-gui"] = InstalledPackageV2{Version: "1.0.0", Manifest: &PackageManifestV2{Package: "mynet-gui", Version: "1.0.0"}}
	in.Installed["mynet-tray"] = InstalledPackageV2{Version: "1.0.0", Manifest: &PackageManifestV2{Package: "mynet-tray", Version: "1.0.0"}}
	check := func(request string, wantRequired, wantOptional string) {
		t.Helper()
		in.Request.Package = request
		required, optional := PlanIndexScopesV2(in)
		products := func(scopes []IndexScopeV2) string {
			var names []string
			for _, scope := range scopes {
				names = append(names, scope.Product)
			}
			return strings.Join(names, ",")
		}
		if products(required) != wantRequired || products(optional) != wantOptional {
			t.Fatalf("request %q: required %v optional %v", request, required, optional)
		}
	}
	const core = "mynet-updater,mynet-agent,gnb"
	check("", core, "mynet-gui,mynet-tray,utc-client")
	check("mynet-agent", core, "mynet-gui,mynet-tray")
	check("mynet-gui", core+",mynet-gui", "mynet-tray")
	check("utc-client", core, "mynet-gui,mynet-tray,utc-client")
}
