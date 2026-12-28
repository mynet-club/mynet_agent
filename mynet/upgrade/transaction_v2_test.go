package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type testRuntimeV2 struct{ fail bool }

func (*testRuntimeV2) Running([]string) ([]string, error) { return []string{"mynetd"}, nil }
func (*testRuntimeV2) Stop([]string) error                { return nil }
func (r *testRuntimeV2) StartAndCheck(GenerationV2, []string) error {
	if r.fail {
		r.fail = false
		return errors.New("health failed")
	}
	return nil
}
func (*testRuntimeV2) Preflight(GenerationV2, []string) error { return nil }

func TestGenerationTransaction(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	build := func(version string) []string {
		var files []string
		for _, name := range []string{"mynet-agent", "mynet-updater"} {
			spec := defaultAgentSpecPU02(target)
			spec.Package = name
			spec.Version = version
			spec.BuildID = "test-" + name + "-" + version
			spec.Requires = map[string]map[string]any{}
			if name == "mynet-updater" {
				spec.Install.Restart = []string{}
			}
			payload := t.TempDir()
			writePayloadFilesPU02(t, payload, map[string][]byte{"bin/" + name: []byte(version)})
			f := filepath.Join(t.TempDir(), "pkg.tgz")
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
			if err = os.WriteFile(f+".sig", []byte(sig), 0600); err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
		return files
	}
	first, second := build("1.0.0"), build("1.1.0")
	for _, phase := range []string{"STAGING", "PREPARED", "ACTIVATED", "HEALTH_CHECKING", "COMMITTED", "ROLLING_BACK", "manual"} {
		t.Run(phase, func(t *testing.T) {
			runtime := &testRuntimeV2{}
			e := ExecutorV2{Root: t.TempDir(), State: t.TempDir(), Keys: []string{pub}, Target: target, Runtime: runtime}
			old, err := e.Apply(first, nil, nil, "one")
			if err != nil {
				t.Fatal(err)
			}
			if phase == "manual" {
				secondTx, err := e.Apply(second, nil, nil, "two")
				if err != nil {
					t.Fatal(err)
				}
				again, err := e.Apply(second, nil, nil, "two")
				if err != nil || again.ID != secondTx.ID {
					t.Fatal("non-idempotent retry", err)
				}
				if _, err = e.Rollback(secondTx.Next, "three"); err != nil {
					t.Fatal(err)
				}
				if _, err = e.Apply(second[:1], nil, nil, "four"); err != nil {
					t.Fatal(err)
				}
				runtime.fail = true
				if tx, err := e.Apply(second[1:], nil, nil, "five"); err == nil || tx.Phase != "ROLLED_BACK" {
					t.Fatal(tx, err)
				}
				return
			}
			runtime.fail = phase == "ROLLING_BACK"
			e.checkpoint = func(p string) {
				if p == phase {
					panic(p)
				}
			}
			func() {
				defer func() {
					if recover() != phase {
						t.Fatal("checkpoint not reached")
					}
				}()
				e.Apply(second, nil, nil, "two")
			}()
			e.checkpoint = nil
			for i := 0; i < 2; i++ {
				if _, err = e.Recover(); err != nil {
					t.Fatal(err)
				}
				g, err := LoadGenerationV2(e.Root)
				if err != nil {
					t.Fatal(err)
				}
				want := "1.0.0"
				if phase == "COMMITTED" {
					want = "1.1.0"
				} else if g.ID != old.Next {
					t.Fatal("wrong generation")
				}
				if len(g.Packages) != 2 {
					t.Fatal("missing package")
				}
				for _, r := range g.Packages {
					if r.Version != want {
						t.Fatal("mixed generation", r)
					}
				}
			}
		})
	}
}

func TestTransactionGNBLegacyGuard(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	target := PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}
	pack := func(version, id string) string {
		spec := defaultAgentSpecPU02(target)
		spec.Package, spec.Version, spec.BuildID = "gnb", version, id
		spec.Requires = nil
		spec.Install.Restart = []string{"gnb"}
		payload := t.TempDir()
		writePayloadFilesPU02(t, payload, map[string][]byte{"bin/gnb": []byte(version)})
		f := filepath.Join(t.TempDir(), "pkg.tgz")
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
		if err = os.WriteFile(f+".sig", []byte(sig), 0600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	e := ExecutorV2{Root: t.TempDir(), State: t.TempDir(), Keys: []string{pub}, Target: target, Runtime: &testRuntimeV2{}}
	old, err := e.Apply([]string{pack("1.6.9.2", "baseline")}, nil, nil, "base")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := e.Apply([]string{pack("1.7.0-beta", "candidate")}, nil, nil, "update")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"1.6.9.2", "1.7.0-beta"} {
		if _, err = e.Apply([]string{pack(v, "other-"+v)}, nil, nil, "reject-"+v); err == nil || err.Error() != "gnb: downgrade or version conflict" {
			t.Fatalf("unexpected result for %s: %v", v, err)
		}
		g, err := LoadGenerationV2(e.Root)
		if err != nil || g.ID != tx.Next || g.Packages["gnb"].BuildID != "candidate" {
			t.Fatal(v, g, err)
		}
	}
	if _, err = e.Rollback(tx.Next, "restore"); err != nil {
		t.Fatal(err)
	}
	g, err := LoadGenerationV2(e.Root)
	if err != nil || g.ID != old.Next || g.Packages["gnb"].BuildID != "baseline" {
		t.Fatal(g, err)
	}
}
