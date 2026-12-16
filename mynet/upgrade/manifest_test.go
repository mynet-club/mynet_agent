package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func shaHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestVerifyAndParseReleaseManifestAndAlignment(t *testing.T) {
	pubB64, privB64, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	prefix := t.TempDir()
	binDir := filepath.Join(prefix, "bin")
	confLocal := filepath.Join(t.TempDir(), "conf", "local")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(confLocal, 0o700); err != nil {
		t.Fatal(err)
	}

	mynetBytes := []byte("mynet-bin-v0.5.0-rc.13")
	mynetdBytes := []byte("mynetd-embed-v0.5.0-rc.13")
	gnbBytes := []byte("gnb-bin-1.6.8")
	utcdBytes := []byte("utcd-bin-e4b4579")
	desktopBytes := []byte("desktop-exe-0.5.0-rc.13")
	kbBytes := []byte(`{"version":"v20261216.1","generated_at":"2026-12-16T00:00:00Z","lang":"zh-CN","chunks":[]}`)

	for name, data := range map[string][]byte{
		"mynet":  mynetBytes,
		"mynetd": mynetdBytes,
		"gnb":    gnbBytes,
		"utcd":   utcdBytes,
	} {
		if err := os.WriteFile(filepath.Join(binDir, name), data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(confLocal, "tips_kb.json"), kbBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	guiTree := shaHex([]byte("gui-tree"))
	mcpDigest := shaHex([]byte("mcp-digest"))

	manifest := ReleaseManifest{
		Schema:         2,
		ProductVersion: "v0.5.0-rc.13",
		Semver:         "0.5.0-rc.13",
		Channel:        "beta",
		ReleasedAt:     "2026-12-16T00:00:00Z",
		Components: ReleaseManifestComponents{
			DesktopShell: DesktopShellComponent{
				VersionMode: "product",
				Version:     "0.5.0-rc.13",
				Delivery:    "installer_bundle",
				Platforms: map[string]DesktopShellPlatform{
					"darwin_arm64": {
						InstallerFile:    "mynet_darwin_arm64_v0.5.0-rc.13.pkg",
						InstallerSHA256:  shaHex([]byte("pkg")),
						ExecutableSHA256: shaHex(desktopBytes),
					},
				},
			},
			Agent: AgentComponent{
				VersionMode: "product",
				Version:     "v0.5.0-rc.13",
				Commit:      "1111111111111111111111111111111111111111",
				Delivery:    "installer_bundle_and_archive",
				Platforms: map[string]AgentPlatform{
					"darwin_arm64": {
						MynetdEmbedSHA256: shaHex(mynetdBytes),
						MynetSHA256:       shaHex(mynetBytes),
					},
				},
			},
			EmbeddedGUI: EmbeddedGUIComponent{
				VersionMode:   "product",
				Version:       "v0.5.0-rc.13",
				GUITreeSHA256: guiTree,
				Delivery:      "embedded_in_mynetd",
			},
			Tray: TrayComponent{
				VersionMode:     "product",
				Version:         "v0.5.0-rc.13",
				DesktopDelivery: "bundled_in_desktop_shell",
				LiteDelivery:    "mynet_tray_binary",
			},
			GNB: GNBComponent{
				VersionMode: "semver",
				Version:     "1.6.8",
				Delivery:    "installer_bundle_and_archive",
				Platforms: map[string]map[string]string{
					"darwin_arm64": {"gnb": shaHex(gnbBytes)},
				},
			},
			UTC: UTCComponent{
				VersionMode: "commit",
				Version:     "e4b4579",
				Delivery:    "installer_bundle_and_archive",
				Platforms: map[string]UTCPlatform{
					"darwin_arm64": {Binary: "utcd", SHA256: shaHex(utcdBytes)},
				},
			},
			MCP: MCPComponent{
				VersionMode:     "derived_from_agent",
				ProtocolVersion: "2024-11-05",
				ToolsDigest:     mcpDigest,
				Delivery:        "embedded_in_mynetd",
			},
			TipsKB: TipsKBComponent{
				VersionMode: "content_version",
				Version:     "v20261216.1",
				SHA256:      shaHex(kbBytes),
				Delivery:    "bundled_baseline_plus_ctl_sync",
			},
		},
	}

	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignFileBytes(privB64, raw)
	if err != nil {
		t.Fatal(err)
	}

	// Valid signature
	parsed, err := VerifyAndParseReleaseManifest(raw, []byte(sig), []string{pubB64})
	if err != nil {
		t.Fatalf("expected valid manifest: %v", err)
	}

	// Tampered manifest must fail
	tampered := append([]byte{}, raw...)
	tampered[0] = ' '
	if _, err := VerifyAndParseReleaseManifest(tampered, []byte(sig), []string{pubB64}); err == nil {
		t.Fatalf("expected tampered manifest to fail signature check")
	}

	// Full aligned desktop check
	opts := AlignmentOptions{
		InstallMode:        "desktop",
		PlatformKey:        "darwin_arm64",
		BinDir:             binDir,
		PrefixDir:          prefix,
		ConfLocalDir:       confLocal,
		AgentProduct:       "mynet-lite",
		AgentVersion:       "v0.5.0-rc.13",
		GUITreeSHA256:      guiTree,
		MCPProtocolVersion: "2024-11-05",
		MCPToolsDigest:     mcpDigest,
		ClientHello: &ClientHello{
			ClientType:       "desktop",
			DesktopVersion:   "0.5.0-rc.13",
			DesktopExeSHA256: shaHex(desktopBytes),
			TrayBundled:      true,
		},
	}
	res := VerifyManifestAlignment(parsed, opts)
	if !res.Aligned {
		t.Fatalf("expected aligned=true, got misaligned=%v components=%+v", res.Misaligned, res.Components)
	}

	// Stale desktop shell -> must detect misalignment
	optsBadShell := opts
	optsBadShell.ClientHello = &ClientHello{
		ClientType:       "desktop",
		DesktopVersion:   "0.5.0-rc.12",
		DesktopExeSHA256: shaHex([]byte("old-shell")),
		TrayBundled:      true,
	}
	resBad := VerifyManifestAlignment(parsed, optsBadShell)
	if resBad.Aligned {
		t.Fatalf("expected aligned=false for stale desktop shell")
	}
	if len(resBad.Misaligned) == 0 {
		t.Fatalf("expected misaligned list to include desktop_shell")
	}

	// Stale tips_kb -> must detect misalignment
	if err := os.WriteFile(filepath.Join(confLocal, "tips_kb.json"), []byte(`{"version":"v20261201.1","generated_at":"2026-12-01T00:00:00Z","lang":"zh-CN","chunks":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	resBadKB := VerifyManifestAlignment(parsed, opts)
	if resBadKB.Aligned {
		t.Fatalf("expected aligned=false when tips_kb is stale")
	}
}
