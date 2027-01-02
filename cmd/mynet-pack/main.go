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
	var payload, out, channel, keyFile, sums, guiCommit, shellSource string
	var rescueOnly, online bool
	fs.BoolVar(&online, "online-shell", false, "include signed native shell payload for updater >=1.1.8")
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
	fs.StringVar(&shellSource, "shell-source", "", "built native shell binary, .app bundle, or OpenWrt package for identity attestation")
	fs.StringVar(&out, "out", "", "new release output directory")
	fs.StringVar(&channel, "channel", "beta", "release channel")
	fs.StringVar(&keyFile, "key-file", "", "path to Ed25519 signing key")
	fs.StringVar(&sums, "gnb-checksums", "", "SHA256SUMS from the GNB build")
	fs.BoolVar(&rescueOnly, "rescue-only", false, "Linux Agent with embedded rescue page but no embedded SPA")
	fs.StringVar(&guiCommit, "gui-commit", "", "source commit of the embedded GUI")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || (payload == "" && shellSource == "") || out == "" || keyFile == "" {
		fs.Usage()
		return 2
	}
	if online {
		if (spec.Package != "mynet-desktop" && spec.Package != "mynet-tray") || shellSource == "" || channel != "beta" {
			return 2
		}
		spec.Install.MinUpdaterVersion = "1.1.8"
	}
	if err := pack(spec, payload, out, channel, keyFile, sums, guiCommit, shellSource, rescueOnly); err != nil {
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

func pack(spec upgrade.PackageBuildSpecV2, payload, out, channel, keyFile, sums, guiCommit, shellSource string, rescueOnly bool) error {
	out, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		return fmt.Errorf("output directory already exists or is inaccessible: %s", out)
	}
	version, err := upgrade.ParsePackageVersionV2(spec.Package, strings.TrimPrefix(spec.Version, "v"))
	if err != nil {
		return fmt.Errorf("package version: %w", err)
	}
	spec.Version = strings.TrimPrefix(spec.Version, "v")
	if !slices.Contains([]string{"stable", "beta", "dev"}, channel) || (channel == "stable" && len(version.Prerelease) != 0) {
		return fmt.Errorf("channel %q does not accept version %q", channel, spec.Version)
	}
	if spec.Package == "gnb" && version.Major == 1 && version.Minor == 7 {
		if err := checkGNB17Channel(spec.Version, channel); err != nil {
			return err
		}
	}
	if shellSource != "" {
		if payload != "" {
			return fmt.Errorf("-shell-source and -payload are mutually exclusive")
		}
		genPayload, err := os.MkdirTemp("", ".mynet-pack-shell-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(genPayload)
		payload = genPayload
	}
	// Fail before signing, even for packages built outside gnb-dist.
	if err := checkFriendLANPayload(spec.Package, spec.Target.OS, payload); err != nil {
		return err
	}
	online := spec.Install.MinUpdaterVersion == "1.1.8"
	if err := setContract(&spec, payload, sums, guiCommit, shellSource, rescueOnly); err != nil {
		return err
	}
	if online {
		spec.Install.MinUpdaterVersion = "1.1.8"
		if err := copyShellPayload(spec, payload, shellSource); err != nil {
			return err
		}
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

func setContract(spec *upgrade.PackageBuildSpecV2, payload, sums, guiCommit, shellSource string, rescueOnly bool) error {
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
		if spec.Target.OS != "openwrt" {
			spec.Install.MinUpdaterVersion = upgrade.UpdaterVersionV2
		}
		programs = []string{"mynet", "mynetd"}
		spec.Install.Restart = []string{"mynetd"}
		spec.Provides["localapi"] = upgrade.ProvidedInterfaceV2{Version: "1.5.0"}
		spec.Provides["nodeface"] = upgrade.ProvidedInterfaceV2{Version: "1.0.0"}
		require("gnb", "gnb_proto", ">=1.7.0,<2.0.0", "p2_proxy", "friend_lan")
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
			if sha := os.Getenv("XFER_COMMIT"); sha != "" {
				version := os.Getenv("XFER_VERSION")
				if _, err := upgrade.ParseVersionV2(version, false); err != nil {
					return fmt.Errorf("invalid XFER_VERSION: %w", err)
				}
				spec.Provides["xfer"] = upgrade.ProvidedInterfaceV2{Version: version}
				spec.Sources["mynet_xfer"] = sha
				spec.Provides["localapi"] = upgrade.ProvidedInterfaceV2{Version: "1.5.0", Features: []string{"xfer"}}
			}
		}
		api := spec.Provides["localapi"]
		api.Features = append(api.Features, "friend_lan")
		spec.Provides["localapi"] = api
		if spec.Target.OS == "darwin" || spec.Target.OS == "windows" {
			api.Features = append(api.Features, "shell_update")
			spec.Provides["localapi"] = api
		}
	case "mynet-updater":
		programs = []string{"mynet-updater"}
	case "gnb":
		programs = []string{"gnb", "gnb_ctl", "gnb_es", "gnb_crypto"}
		spec.Install.Restart = []string{"gnb"}
		spec.Provides["gnb_proto"] = upgrade.ProvidedInterfaceV2{Version: "1.6.0", Features: []string{"p2_proxy"}}
		version, err := upgrade.ParsePackageVersionV2("gnb", spec.Version)
		if err != nil {
			return err
		}
		sourceVersion := ""
		if version.Major == 1 && version.Minor == 7 {
			sourceVersion = version.Normalized
			// The original managed beta embedded its upstream version without the suffix.
			if sourceVersion == "1.7.0-beta" {
				sourceVersion = "1.7.0"
			}
			spec.Provides["gnb_proto"] = upgrade.ProvidedInterfaceV2{Version: "1.7.0", Features: []string{"p2_proxy"}}
		}
		if sourceVersion == "1.7.0-beta-rc.4" || sourceVersion == "1.7.0-beta-rc.5" {
			spec.Provides["gnb_proto"] = upgrade.ProvidedInterfaceV2{Version: "1.7.0", Features: []string{"p2_proxy", "friend_lan"}}
		}
		if err := verifyGNBBuild(payload, sums, ext, programs, sourceVersion); err != nil {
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
		require("mynet-agent", "localapi", ">=1.5.0,<2.0.0", "friend_lan")
		return requireRegular(filepath.Join(payload, "gui", "index.html"))
	case "mynet-desktop", "mynet-tray", "luci-app-mynet":
		require("mynet-agent", "localapi", ">=1.0.0,<2.0.0")
		return prepareNativeIdentity(*spec, payload, shellSource)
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
	if name == "mynetd" && spec.Sources["mynet_xfer"] != "" && (settings["CGO_ENABLED"] != "1" || !slices.Contains(strings.Split(settings["-tags"], ","), "mynet_xfer")) {
		return fmt.Errorf("Xfer source declared without native engine")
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

// Only the managed Beta is active until the upstream Release is integrated.
func approvedGNBReleaseCandidate(version string) bool {
	switch version {
	case "1.7.0-beta-rc.1", "1.7.0-beta-rc.2", "1.7.0-beta-rc.3", "1.7.0-beta-rc.4", "1.7.0-beta-rc.5":
		return true
	}
	return false
}

func checkGNB17Channel(version, channel string) error {
	if channel == "beta" && (version == "1.7.0-beta" || approvedGNBReleaseCandidate(version)) {
		return nil
	}
	return fmt.Errorf("unapproved GNB 1.7 version %q for channel %q", version, channel)
}

// Cross-built targets cannot be executed on the packer. The modular CLI
// emits separate C strings, so require the fragments and implementation markers.
func hasModularProbe(binary []byte) bool {
	for _, marker := range []string{"Features:\x00", " probe-v1 probe-v2\x00", " proxy\x00", "/proxy.conf", "/probe.enabled"} {
		if !bytes.Contains(binary, []byte(marker)) {
			return false
		}
	}
	return true
}

func verifyGNBBuild(payload, sums, ext string, programs []string, sourceVersion string) error {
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
		if name != "gnb" {
			continue
		}
		if sourceVersion != "" {
			if !hasModularProbe(binary) {
				return fmt.Errorf("managed GNB missing Probe v2 or Proxy capability")
			}
			// A Dev snapshot and a managed revision can share the same upstream
			// protocol. Require the binary's own revision before signing.
			label := "Dev " + sourceVersion
			if approvedGNBReleaseCandidate(sourceVersion) {
				label = sourceVersion
			}
			banner := "GNB version " + label + "  protocol version 1.7.0\x00"
			if !bytes.Contains(binary, []byte(banner)) {
				return fmt.Errorf("GNB binary does not match expected version %s", sourceVersion)
			}
		} else if !bytes.Contains(binary, []byte("Features: proxy")) {
			return fmt.Errorf("GNB binary lacks declared p2_proxy capability")
		}
	}
	return nil
}

func prepareNativeIdentity(spec upgrade.PackageBuildSpecV2, payload, shellSource string) error {
	if shellSource == "" {
		return fmt.Errorf("%s requires -shell-source pointing to the built native artifact", spec.Package)
	}
	info, err := os.Stat(shellSource)
	if err != nil {
		return fmt.Errorf("%s shell-source: %w", spec.Package, err)
	}
	binaryPath := shellSource
	metaFile := "shell-identity.json"
	plistVersion := ""
	switch spec.Package {
	case "mynet-desktop":
		if spec.Target.OS != "darwin" && spec.Target.OS != "windows" {
			return fmt.Errorf("mynet-desktop only supports darwin/windows, got %s", spec.Target.OS)
		}
		if spec.Target.OS == "darwin" && info.IsDir() {
			plistBytes, err := os.ReadFile(filepath.Join(shellSource, "Contents", "Info.plist"))
			if err != nil {
				return fmt.Errorf("read app Info.plist: %w", err)
			}
			plistVersion = extractPlistString(string(plistBytes), "CFBundleShortVersionString")
			if plistVersion != strings.TrimSuffix(spec.Version, "+online.1") {
				return fmt.Errorf("Info.plist CFBundleShortVersionString %q != package version %q", plistVersion, spec.Version)
			}
			binaryPath = filepath.Join(shellSource, "Contents", "MacOS", "mynet-desktop")
		}
	case "mynet-tray":
		if spec.Target.OS != "darwin" && spec.Target.OS != "windows" {
			return fmt.Errorf("mynet-tray only supports darwin/windows, got %s", spec.Target.OS)
		}
		if spec.Target.OS == "darwin" && info.IsDir() {
			plist, err := os.ReadFile(filepath.Join(shellSource, "Contents", "Info.plist"))
			if err != nil {
				return err
			}
			plistVersion = extractPlistString(string(plist), "CFBundleShortVersionString")
			if plistVersion != strings.TrimSuffix(spec.Version, "+online.1") {
				return fmt.Errorf("tray version mismatch")
			}
			binaryPath = filepath.Join(shellSource, "Contents", "MacOS", "MyNet")
		}
	case "luci-app-mynet":
		if spec.Target.OS != "openwrt" {
			return fmt.Errorf("luci-app-mynet only supports openwrt, got %s", spec.Target.OS)
		}
		ext := strings.ToLower(filepath.Ext(shellSource))
		if ext != ".ipk" && ext != ".apk" {
			return fmt.Errorf("luci-app-mynet shell-source must be .ipk or .apk: %s", shellSource)
		}
		metaFile = "native-identity.json"
	}
	if err := requireRegular(binaryPath); err != nil {
		return err
	}
	raw, err := os.ReadFile(binaryPath)
	if err != nil {
		return err
	}
	if spec.Package == "mynet-desktop" || spec.Package == "mynet-tray" {
		if err := verifyNativeBinaryMagic(raw, spec.Target.OS); err != nil {
			return fmt.Errorf("%s: %w", spec.Package, err)
		}
		if spec.Package == "mynet-tray" {
			if bi, err := buildinfo.ReadFile(binaryPath); err == nil {
				settings := make(map[string]string)
				for _, s := range bi.Settings {
					settings[s.Key] = s.Value
				}
				if (settings["GOOS"] != "" && settings["GOOS"] != spec.Target.OS) ||
					(settings["GOARCH"] != "" && settings["GOARCH"] != spec.Target.Arch) {
					return fmt.Errorf("mynet-tray target mismatch: %s/%s != %s/%s", settings["GOOS"], settings["GOARCH"], spec.Target.OS, spec.Target.Arch)
				}
			}
		}
	}
	sum := sha256.Sum256(raw)
	doc := map[string]any{
		"package":       spec.Package,
		"version":       spec.Version,
		"build_id":      spec.BuildID,
		"git_commit":    spec.GitCommit,
		"target":        spec.Target,
		"upgrade_route": "native_installer",
		"source_name":   filepath.Base(binaryPath),
		"source_size":   len(raw),
		"source_sha256": hex.EncodeToString(sum[:]),
	}
	if plistVersion != "" {
		doc["bundle_short_version"] = plistVersion
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	metaDir := filepath.Join(payload, "meta")
	if err := os.MkdirAll(metaDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(metaDir, metaFile), append(encoded, '\n'), 0o644)
}

func verifyNativeBinaryMagic(raw []byte, targetOS string) error {
	switch targetOS {
	case "darwin":
		if len(raw) >= 4 {
			m := raw[:4]
			if bytes.Equal(m, []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
				bytes.Equal(m, []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
				bytes.Equal(m, []byte{0xca, 0xfe, 0xba, 0xbe}) ||
				bytes.Equal(m, []byte{0xbe, 0xba, 0xfe, 0xca}) {
				return nil
			}
		}
		return fmt.Errorf("not a Mach-O binary")
	case "windows":
		if len(raw) >= 2 && raw[0] == 'M' && raw[1] == 'Z' {
			return nil
		}
		return fmt.Errorf("not a Windows PE binary")
	default:
		return fmt.Errorf("unsupported native OS %q", targetOS)
	}
}

func extractPlistString(plist, key string) string {
	marker := "<key>" + key + "</key>"
	i := strings.Index(plist, marker)
	if i < 0 {
		return ""
	}
	rest := plist[i+len(marker):]
	start := strings.Index(rest, "<string>")
	if start < 0 {
		return ""
	}
	rest = rest[start+len("<string>"):]
	end := strings.Index(rest, "</string>")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:end])
}

// Keep executable bytes non-executable in the signed store. Only the native
// activation path can materialize them at a fixed, edition-specific location.
func copyShellPayload(s upgrade.PackageBuildSpecV2, root, src string) error {
	dir := filepath.Join(root, "shell")
	if err := os.Mkdir(dir, 0755); err != nil {
		return err
	}
	files := map[string]string{"binary": src}
	if s.Target.OS == "darwin" {
		exe := "mynet-desktop"
		if s.Package == "mynet-tray" {
			exe = "MyNet"
		}
		for name, path := range map[string]string{"binary": "MacOS/" + exe, "info": "Info.plist", "icon": "Resources/AppIcon.icns", "seal": "_CodeSignature/CodeResources"} {
			files[name] = filepath.Join(src, "Contents", path)
		}
		optional := map[string]string{
			"assets_car": "Resources/Assets.car",
		}
		if s.Package == "mynet-desktop" {
			optional["xfer_panel"] = "MacOS/mynet-xfer-panel"
		}
		for name, path := range optional {
			full := filepath.Join(src, "Contents", path)
			if st, err := os.Stat(full); err == nil && st.Mode().IsRegular() {
				files[name] = full
			}
		}
	}
	for name, p := range files {
		if err := requireRegular(p); err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(dir, name), b, 0644); err != nil {
			return err
		}
	}
	meta := filepath.Join(root, "meta", "shell-identity.json")
	b, err := os.ReadFile(meta)
	if err != nil {
		return err
	}
	return os.WriteFile(meta, []byte(strings.Replace(string(b), `"native_installer"`, `"online_shell"`, 1)), 0644)
}
