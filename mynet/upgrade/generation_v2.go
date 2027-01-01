package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// UpdaterVersionV2 is the current mynet-updater protocol and binary version.
const UpdaterVersionV2 = "1.1.11"

type ReleaseV2 struct {
	BuildID        string `json:"build_id"`
	Version        string `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	ArchiveSHA256  string `json:"archive_sha256"`
	Signer         string `json:"signer"`
}

const OpenWrtOwnerStandaloneTgz = "standalone-tgz"

type GenerationV2 struct {
	ID       string               `json:"id"`
	Packages map[string]ReleaseV2 `json:"packages"`
}

func InstallRootV2() string {
	if p := os.Getenv("MYNET_INSTALL_ROOT"); filepath.IsAbs(p) {
		return p
	}
	return defaultManagedRootV2()
}

func HostTargetV2() PackageTargetV2 {
	p := strings.SplitN(HostPlatform(), "/", 2)
	t := PackageTargetV2{OS: p[0], Arch: p[1]}
	switch t.OS {
	case "linux":
		t.Libc = "glibc"
	case "darwin":
		t.Libc = "darwin"
	case "windows":
		t.Libc = "msvc"
	case "openwrt":
		t.Libc = "musl"
		t.SDKSeries = HostOpenWrtSeries()
		// OpenWrt 采用通用指令集（amd64 / arm64 / armv7）发行，默认保持 abi 为空，
		// 使所有同指令集芯片（如 aarch64_cortex-a53/a72/generic）统一匹配通用包；
		// 仅在用户显式设置 MYNET_OPENWRT_ABI 时透传精确 ABI。
		if abi := strings.ToLower(strings.TrimSpace(os.Getenv("MYNET_OPENWRT_ABI"))); abi != "" {
			t.ABI = abi
		}
	}
	return t
}

func ReleaseDirV2(root, product, build string) string {
	return filepath.Join(root, "packages", product, "releases", build)
}

// One reference selects the entire set. Readers pin the returned generation.
func LoadGenerationV2(root string) (GenerationV2, error) {
	raw, err := os.ReadFile(filepath.Join(root, "active"))
	if errors.Is(err, os.ErrNotExist) {
		return GenerationV2{Packages: map[string]ReleaseV2{}}, nil
	}
	if err != nil {
		return GenerationV2{}, err
	}
	return loadGeneration(root, strings.TrimSpace(string(raw)))
}
func loadGeneration(root, id string) (GenerationV2, error) {
	var g GenerationV2
	if !contractBuildID.MatchString(id) {
		return g, errors.New("invalid generation ID")
	}
	b, err := os.ReadFile(filepath.Join(root, "generations", id+".json"))
	if err != nil {
		return g, err
	}
	if json.Unmarshal(b, &g) != nil || g.ID != id || len(g.Packages) == 0 {
		return g, errors.New("invalid generation")
	}
	for product, r := range g.Packages {
		if !LogicalPackagesV2[product] || !contractBuildID.MatchString(r.BuildID) {
			return g, errors.New("invalid release reference")
		}
	}
	return g, nil
}

func putAtomicV2(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".update-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func saveJSONV2(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return putAtomicV2(path, b, 0644)
}

type TransactionV2 struct {
	Shell        string    `json:"shell,omitempty"`
	ShellSession uint32    `json:"shell_session,omitempty"`
	ShellRunning bool      `json:"shell_running,omitempty"`
	ID           string    `json:"transaction_id"`
	Key          string    `json:"idempotency_key"`
	Plan         string    `json:"plan_id"`
	Phase        string    `json:"phase"`
	Old          string    `json:"previous"`
	Next         string    `json:"generation"`
	Services     []string  `json:"services"`
	Reason       string    `json:"reason,omitempty"`
	Updated      time.Time `json:"updated_at"`
}

func StatusV2(root string) (TransactionV2, error) {
	var tx TransactionV2
	b, err := os.ReadFile(filepath.Join(root, "transaction.json"))
	if errors.Is(err, os.ErrNotExist) {
		return tx, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &tx)
	}
	return tx, err
}

type ExecutorV2 struct {
	Root, State string
	Target      PackageTargetV2
	Keys        []string
	// Runtime callbacks are provided only by the installed updater, never by a plan.
	Runtime     RuntimeV2
	checkpoint  func(string)
	moveHook    func(string)
	restoreHook func(string)
}

type RuntimeV2 interface {
	Running(changed []string) ([]string, error)
	Stop([]string) error
	StartAndCheck(GenerationV2, []string) error
	Preflight(GenerationV2, []string) error
}

func (e ExecutorV2) record(tx *TransactionV2, phase string) error {
	tx.Phase = phase
	tx.Updated = time.Now().UTC()
	if err := saveJSONV2(filepath.Join(e.Root, "transaction.json"), tx); err != nil {
		return err
	}
	if e.checkpoint != nil {
		e.checkpoint(phase)
	}
	return nil
}

func (e ExecutorV2) validate(g GenerationV2) error {
	trust, err := LoadIndexTrustV2(e.State)
	if err != nil {
		return err
	}
	manifests := map[string]PackageManifestV2{}
	for product, r := range g.Packages {
		dir := ReleaseDirV2(e.Root, product, r.BuildID)
		file := filepath.Join(dir, PackageManifestFilenameV2)
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(file + ".sig")
		if err != nil {
			return err
		}
		if err = VerifyRawSignatureV2(DomainPackageManifestV2, raw, string(sig), e.Keys); err != nil {
			return err
		}
		signer := strings.Split(strings.TrimSpace(string(sig)), ":")[1]
		hash, err := fileSHA256Hex(file)
		if err != nil || hash != r.ManifestSHA256 || trust.Artifacts[r.ArchiveSHA256] || trust.Keys[signer] || trust.Keys[r.Signer] {
			return fmt.Errorf("%s: untrusted release", product)
		}
		m, err := ValidatePackageManifestV2Raw(raw)
		if err != nil {
			return err
		}
		if m.Package != product || m.BuildID != r.BuildID || m.Version != r.Version {
			return fmt.Errorf("%s: wrong release", product)
		}
		if err = MatchPackageTargetV2(m.Target, e.Target); err != nil {
			return err
		}
		for rel, want := range m.Files {
			path, err := safeJoinIsolatedV2(dir, rel)
			if err != nil {
				return err
			}
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("missing file %s", rel)
			}
			got, err := fileSHA256Hex(path)
			if err != nil || got != want {
				return fmt.Errorf("corrupt file %s", rel)
			}
		}
		manifests[product] = *m
	}
	return ValidateSetV2(manifests)
}

func LoadPreviousGenerationV2(root string) (GenerationV2, error) {
	b, err := os.ReadFile(filepath.Join(root, "previous"))
	if errors.Is(err, os.ErrNotExist) {
		return GenerationV2{}, nil
	}
	if err != nil {
		return GenerationV2{}, err
	}
	return loadGeneration(root, strings.TrimSpace(string(b)))
}
