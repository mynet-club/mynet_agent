package upgrade

import (
	"archive/tar"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestPU02ReviewStagePolicy(t *testing.T) {
	pub, priv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	writePayloadFilesPU02(t, src, map[string][]byte{"bin/mynet": []byte("fixture")})
	host := PackageTargetV2{OS: "linux", Arch: "amd64"}
	spec := defaultAgentSpecPU02(host)
	pkg, err := BuildSignedPackageV2(src, filepath.Join(t.TempDir(), "fixture.tgz"), spec, priv)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	opts := StagePackageOptionsV2{StagingRoot: root, ExpectedArchiveSHA256: pkg.ArchiveSHA256, TrustedPublicKeys: []string{pub}, ExpectedTarget: &host, CurrentUpdaterVersion: "1.0.0"}
	for _, tc := range []struct {
		name   string
		change func(*StagePackageOptionsV2)
	}{
		{"missing updater", func(o *StagePackageOptionsV2) { o.CurrentUpdaterVersion = "" }},
		{"explicit empty restart set", func(o *StagePackageOptionsV2) { o.AllowedRestartServices = []string{} }},
		{"wrong package", func(o *StagePackageOptionsV2) { o.ExpectedPackage = "gnb" }},
		{"wrong version", func(o *StagePackageOptionsV2) { o.ExpectedVersion = "0.0.1" }},
		{"wrong build", func(o *StagePackageOptionsV2) { o.ExpectedBuildID = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := opts
			tc.change(&o)
			if st, err := VerifyAndStagePackageV2(pkg.ArchivePath, o); err == nil {
				st.Cleanup()
				t.Fatal("unexpected successful stage")
			}
			assertStagingRootEmptyPU02(t, root)
		})
	}
	t.Run("binary target cannot be generic", func(t *testing.T) {
		spec.Target = PackageTargetV2{OS: "any", Arch: "all", PlatformIndependent: true}
		if _, _, err := GeneratePackageManifestV2(src, spec); err == nil {
			t.Fatal("generic Agent accepted")
		}
	})
	t.Run("corrupt gzip footer", func(t *testing.T) {
		b, err := os.ReadFile(pkg.ArchivePath)
		if err != nil {
			t.Fatal(err)
		}
		b[len(b)-1] ^= 1
		if err := os.WriteFile(pkg.ArchivePath, b, 0600); err != nil {
			t.Fatal(err)
		}
		o := opts
		o.ExpectedArchiveSHA256, err = sha256File(pkg.ArchivePath)
		if err != nil {
			t.Fatal(err)
		}
		if st, err := VerifyAndStagePackageV2(pkg.ArchivePath, o); err == nil {
			st.Cleanup()
			t.Fatal("corrupt gzip accepted")
		}
		assertStagingRootEmptyPU02(t, root)
	})
}

func TestPU02ReviewDirectoryBudget(t *testing.T) {
	for _, ext := range []string{".tgz", ".zip"} {
		t.Run(ext, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "dirs"+ext)
			if ext == ".zip" {
				writeCustomZipPU02(t, dest, []rawZipEntryPU02{{name: "a/"}, {name: "b/"}})
			} else {
				writeCustomTarGzPU02(t, dest, []rawTarEntryPU02{{name: "a/", typeflag: tar.TypeDir}, {name: "b/", typeflag: tar.TypeDir}})
			}
			if _, err := unpackArchiveIsolatedV2(dest, t.TempDir(), (UnpackLimitsV2{MaxFiles: 1}).withDefaults()); err == nil {
				t.Fatal("unbounded directory entries")
			}
		})
	}
}

func TestPU02ReviewSnapshotAndBuildBinding(t *testing.T) {
	src := filepath.Join(t.TempDir(), "sample.zip")
	if err := os.WriteFile(src, []byte("one"), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := sha256File(src)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshotArchiveV2(src, t.TempDir(), st, sum)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("two"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := sha256File(snap); err != nil || got != sum {
		t.Fatal("verified bytes changed")
	}
	if _, err := snapshotArchiveV2(src, t.TempDir(), st, sum); err == nil {
		t.Fatal("wrong hash accepted")
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := copyBuildPayloadV2(io.Discard, in, sum); err == nil {
		t.Fatal("changed payload accepted")
	}
}

func TestPU02ReviewRequirements(t *testing.T) {
	src := t.TempDir()
	writePayloadFilesPU02(t, src, map[string][]byte{"bin/mynet": []byte("fixture")})
	for _, req := range []map[string]any{
		{"optional": "false"},
		{"condition": true},
		{"gnb_proto": map[string]any{"range": ">=1.6.0", "features": []string{"x", "x"}}},
		{"gnb_proto": map[string]any{"range": ">=1.6.0", "unknown": true}},
	} {
		spec := defaultAgentSpecPU02(PackageTargetV2{OS: "linux", Arch: "amd64"})
		spec.Requires["gnb"] = req
		if _, _, err := GeneratePackageManifestV2(src, spec); err == nil {
			t.Errorf("accepted %#v", req)
		}
	}
}
