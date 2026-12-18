package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("mynet-pack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var spec upgrade.PackageBuildSpecV2
	var payload, out, channel, keyFile, sums, guiCommit string
	var rescueOnly bool
	fs.StringVar(&spec.Package, "package", "", "logical product ID")
	fs.StringVar(&spec.Version, "version", "", "package version")
	fs.StringVar(&spec.BuildID, "build-id", "", "unique build attempt identifier")
	fs.StringVar(&spec.GitCommit, "commit", "", "full source commit")
	fs.StringVar(&spec.Target.OS, "os", "", "target operating system")
	fs.StringVar(&spec.Target.Arch, "arch", "", "target architecture")
	fs.StringVar(&spec.Target.Libc, "libc", "", "target libc")
	fs.StringVar(&spec.Target.SDKSeries, "sdk-series", "", "target OpenWrt SDK series")
	fs.StringVar(&spec.Target.ABI, "abi", "", "target ABI")
	fs.StringVar(&payload, "payload", "", "staging directory")
	fs.StringVar(&out, "out", "", "new release output directory")
	fs.StringVar(&channel, "channel", "beta", "release channel")
	fs.StringVar(&keyFile, "key-file", "", "path to Ed25519 signing key")
	fs.StringVar(&sums, "gnb-checksums", "", "SHA256SUMS from the GNB build")
	fs.BoolVar(&rescueOnly, "rescue-only", false, "Linux Agent with embedded rescue page but no embedded SPA")
	fs.StringVar(&guiCommit, "gui-commit", "", "source commit of the embedded GUI")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || payload == "" || out == "" || keyFile == "" {
		fs.Usage()
		return 2
	}
	if err := pack(spec, payload, out, channel, keyFile, sums, guiCommit, rescueOnly); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

type candidate struct {
	Version        string                                 `json:"version"`
	BuildID        string                                 `json:"build_id"`
	Channel        string                                 `json:"channel"`
	Target         upgrade.PackageTargetV2                `json:"target"`
	Size           int64                                  `json:"size"`
	UnpackedSize   int64                                  `json:"unpacked_size"`
	URL            string                                 `json:"url"`
	SHA256         string                                 `json:"sha256"`
	SignatureRef   string                                 `json:"signature_ref"`
	ManifestSHA256 string                                 `json:"manifest_sha256"`
	Provides       map[string]upgrade.ProvidedInterfaceV2 `json:"provides"`
	Requires       map[string]map[string]any              `json:"requires"`
	Install        upgrade.InstallDirectiveV2             `json:"install"`
}

func pack(spec upgrade.PackageBuildSpecV2, payload, out, channel, keyFile, sums, guiCommit string, rescueOnly bool) error {
	out, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		return fmt.Errorf("output directory already exists or is inaccessible: %s", out)
	}
	version, err := upgrade.ParseVersionV2(strings.TrimPrefix(spec.Version, "v"), false)
	if err != nil {
		return fmt.Errorf("package version: %w", err)
	}
	spec.Version = strings.TrimPrefix(spec.Version, "v")
	if !slices.Contains([]string{"stable", "beta", "dev"}, channel) || (channel == "stable" && len(version.Prerelease) != 0) {
		return fmt.Errorf("channel %q does not accept version %q", channel, spec.Version)
	}
	if err := setContract(&spec, payload, sums, guiCommit, rescueOnly); err != nil {
		return err
	}
	key, err := upgrade.LoadKeyFile(keyFile)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(out), ".mynet-pack-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	name := "pkg.tgz"
	if spec.Target.OS == "windows" {
		name = "pkg.zip"
	}
	built, err := upgrade.BuildSignedPackageV2(payload, filepath.Join(tmp, name), spec, key)
	if err != nil {
		return err
	}
	archive, err := os.ReadFile(built.ArchivePath)
	if err != nil {
		return err
	}
	sig, err := upgrade.SignFileBytes(key, archive)
	if err != nil {
		return err
	}
	var unpacked int64
	for file := range built.Manifest.Files {
		info, err := os.Stat(filepath.Join(payload, filepath.FromSlash(file)))
		if err != nil {
			return err
		}
		unpacked += info.Size()
	}
	// CTL bounds extracted bytes, including the package's own signed metadata.
	unpacked += int64(len(built.ManifestRaw) + len(built.Signature) + 1)
	url := fmt.Sprintf("/d/%s/builds/%s/%s", spec.Package, spec.BuildID, name)
	meta := candidate{
		Version: spec.Version, BuildID: spec.BuildID, Channel: channel, Target: spec.Target,
		Size: built.ArchiveSize, UnpackedSize: unpacked, URL: url, SHA256: built.ArchiveSHA256,
		SignatureRef: url + ".sig", ManifestSHA256: built.ManifestSHA256,
		Provides: built.Manifest.Provides, Requires: built.Manifest.Requires, Install: built.Manifest.Install,
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	for filename, data := range map[string][]byte{
		name + ".sig":       []byte(sig + "\n"),
		"MANIFEST.json":     built.ManifestRaw,
		"MANIFEST.json.sig": []byte(built.Signature + "\n"),
		"candidate.json":    append(raw, '\n'),
	} {
		if err := os.WriteFile(filepath.Join(tmp, filename), data, 0o644); err != nil {
			return err
		}
	}
	return os.Rename(tmp, out)
}

func setContract(spec *upgrade.PackageBuildSpecV2, payload, sums, guiCommit string, rescueOnly bool) error {
	spec.Provides = make(map[string]upgrade.ProvidedInterfaceV2)
	spec.Requires = make(map[string]map[string]any)
	spec.Install = upgrade.InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{}}
	require := func(pkg, protocol, version string, features ...string) {
		binding := map[string]any{"range": version}
		if len(features) > 0 {
			binding["features"] = features
		}
		spec.Requires[pkg] = map[string]any{protocol: binding}
	}
	programs, ext := []string{}, ""
	if spec.Target.OS == "windows" {
		ext = ".exe"
	}
	switch spec.Package {
	case "mynet-agent":
		programs = []string{"mynet", "mynetd"}
		spec.Install.Restart = []string{"mynetd"}
		spec.Provides["localapi"] = upgrade.ProvidedInterfaceV2{Version: "1.3.0"}
		spec.Provides["nodeface"] = upgrade.ProvidedInterfaceV2{Version: "1.0.0"}
		require("gnb", "gnb_proto", ">=1.6.0,<2.0.0", "p2_proxy")
		require("utc-client", "utc_proto", ">=2.0.0,<3.0.0")
		spec.Requires["utc-client"]["optional"] = true
		if rescueOnly && spec.Target.OS != "linux" {
			return fmt.Errorf("rescue-only agent builds require Linux")
		}
		if spec.Target.OS != "openwrt" && !rescueOnly {
			if guiCommit == "" {
				return fmt.Errorf("embedded builds require the GUI source commit")
			}
			spec.Sources = map[string]string{"mynet_gui": guiCommit}
		}
	case "mynet-updater":
		programs = []string{"mynet-updater"}
	case "gnb":
		programs = []string{"gnb", "gnb_ctl", "gnb_es", "gnb_crypto"}
		spec.Install.Restart = []string{"gnb"}
		spec.Provides["gnb_proto"] = upgrade.ProvidedInterfaceV2{Version: "1.6.0", Features: []string{"p2_proxy"}}
		if err := verifyGNBBuild(payload, sums, ext, programs); err != nil {
			return err
		}
		if spec.Target.OS == "windows" {
			spec.ExternalAssets = []upgrade.ExternalAssetV2{{
				Path: "bin/wintun.dll", Source: "https://www.wintun.net/", UpstreamVersion: "0.14.1",
				SHA256: "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
			}}
		}
	case "utc-client":
		programs = []string{"utcd", "utc-edge"}
		spec.Install.Restart = []string{"utcd", "utc-edge"}
		spec.Provides["utc_proto"] = upgrade.ProvidedInterfaceV2{Version: "2.0.0"}
	case "mynet-gui":
		spec.Target = upgrade.PackageTargetV2{OS: "any", Arch: "all", PlatformIndependent: true}
		require("mynet-agent", "localapi", ">=1.0.0,<2.0.0")
		return requireRegular(filepath.Join(payload, "gui", "index.html"))
	default:
		return fmt.Errorf("unsupported package %q", spec.Package)
	}
	for _, name := range programs {
		path := filepath.Join(payload, "bin", name+ext)
		if err := requireRegular(path); err != nil {
			return err
		}
		if spec.Package == "mynet-agent" || spec.Package == "mynet-updater" {
			if err := verifyAgentBuild(path, name, *spec, rescueOnly); err != nil {
				return err
			}
		} else if spec.Target.OS == "linux" || spec.Target.OS == "openwrt" {
			if err := verifyELFTarget(path, spec.Target); err != nil {
				return err
			}
		}
	}
	return nil
}

func requireRegular(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("missing regular payload: %s", path)
	}
	return nil
}

func verifyAgentBuild(path, name string, spec upgrade.PackageBuildSpecV2, rescueOnly bool) error {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	settings := make(map[string]string)
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	targetOS, targetArch, tag := spec.Target.OS, spec.Target.Arch, "embed"
	if targetOS == "openwrt" {
		targetOS, tag = "linux", "openwrt"
	}
	if targetArch == "mipsel" {
		targetArch = "mipsle"
	}
	if name == "mynet-updater" {
		tag = ""
	}
	if info.Path != "github.com/mynet-club/mynet_agent/cmd/"+name ||
		settings["GOOS"] != targetOS || settings["GOARCH"] != targetArch ||
		(settings["vcs.revision"] != "" && settings["vcs.revision"] != spec.GitCommit) ||
		!slices.Contains(strings.Fields(settings["-ldflags"]), "github.com/mynet-club/mynet_agent/shared/utils.BuildStamp="+spec.BuildID+"@"+spec.GitCommit) ||
		!slices.Contains(strings.Fields(settings["-ldflags"]), "github.com/mynet-club/mynet_agent/shared/utils.AppVersion="+spec.Version) ||
		(tag != "" && !slices.Contains(strings.Split(settings["-tags"], ","), tag)) ||
		(name != "mynet-updater" && rescueOnly != slices.Contains(strings.Split(settings["-tags"], ","), "mynet_rescue")) {
		return fmt.Errorf("%s does not belong to build %s for %s/%s", name, spec.BuildID, spec.Target.OS, spec.Target.Arch)
	}
	return nil
}

func verifyELFTarget(path string, target upgrade.PackageTargetV2) error {
	exe, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("open target ELF: %w", err)
	}
	defer exe.Close()
	machine := map[string]elf.Machine{
		"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64,
		"arm": elf.EM_ARM, "armv7": elf.EM_ARM, "mips": elf.EM_MIPS, "mipsel": elf.EM_MIPS,
	}[target.Arch]
	if machine == 0 || exe.Machine != machine ||
		(target.Arch == "mipsel" && exe.Data != elf.ELFDATA2LSB) ||
		(target.Arch == "mips" && exe.Data != elf.ELFDATA2MSB) {
		return fmt.Errorf("%s does not match target architecture %s", path, target.Arch)
	}
	// A static executable has no dependency on the target's libc.
	if interp := exe.Section(".interp"); interp != nil {
		raw, err := interp.Data()
		if err != nil {
			return err
		}
		isMusl := bytes.Contains(raw, []byte("ld-musl-"))
		isGlibc := bytes.Contains(raw, []byte("ld-linux"))
		if (target.Libc == "musl" && !isMusl) || (target.Libc == "glibc" && !isGlibc) || target.Libc == "none" {
			return fmt.Errorf("%s ELF interpreter does not match target libc %s", path, target.Libc)
		}
	}
	return nil
}

func verifyGNBBuild(payload, sums, ext string, programs []string) error {
	proof, err := os.Open(sums)
	if err != nil {
		return fmt.Errorf("GNB build checksums: %w", err)
	}
	defer proof.Close()
	hashes := make(map[string]string)
	scan := bufio.NewScanner(proof)
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) == 2 {
			hashes[fields[1]] = fields[0]
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	for _, name := range programs {
		binary, err := os.ReadFile(filepath.Join(payload, "bin", name+ext))
		if err != nil {
			return err
		}
		hash := sha256.Sum256(binary)
		if hashes[name+ext] != hex.EncodeToString(hash[:]) {
			return fmt.Errorf("%s does not match the GNB build checksum", name)
		}
		if name == "gnb" && !bytes.Contains(binary, []byte("Features: proxy")) {
			return fmt.Errorf("GNB binary lacks declared p2_proxy capability")
		}
	}
	return nil
}
