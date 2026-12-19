//go:build (linux || darwin || windows) && embed && !openwrt

package localapi

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/upgrade" // GUARD-OK 测试构造签名发布夹具
)

func TestManagedGUIReleaseSwitchAndRescue(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	pub, key, _, err := upgrade.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	build := func(id, chunk, body string) string {
		t.Helper()
		release := upgrade.ReleaseDirV2(root, guiProduct, id)
		write(filepath.Join(release, "gui", "index.html"), fmt.Sprintf(`<script src="/gui/assets/%s"></script>`, chunk))
		write(filepath.Join(release, "gui", "assets", chunk), body)
		_, raw, err := upgrade.GeneratePackageManifestV2(release, upgrade.PackageBuildSpecV2{
			Package: guiProduct, Version: "1.2.3", BuildID: id, GitCommit: strings.Repeat("b", 40),
			Target:  upgrade.PackageTargetV2{OS: "any", Arch: "all", PlatformIndependent: true},
			Install: upgrade.InstallDirectiveV2{MinUpdaterVersion: "1.0.0", Restart: []string{}},
		})
		if err != nil {
			t.Fatal(err)
		}
		sig, err := upgrade.SignPackageManifestV2(key, raw)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(release, upgrade.PackageManifestFilenameV2), string(raw))
		write(filepath.Join(release, upgrade.PackageManifestFilenameV2+".sig"), sig)
		gen := upgrade.GenerationV2{ID: id, Packages: map[string]upgrade.ReleaseV2{
			guiProduct: {BuildID: id, Version: "1.2.3", ManifestSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))},
		}}
		b, err := json.Marshal(gen)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(root, "generations", id+".json"), string(b))
		return release
	}
	oldChunk, currentChunk := "app-Old12345.js", "app-New12345.js"
	build("prior-build", oldChunk, "previous UI")
	current := build("current-build", currentChunk, "current UI")
	write(filepath.Join(root, "active"), "current-build")
	write(filepath.Join(root, "previous"), "prior-build")

	s := NewServer(Config{})
	h := s.withSecurity(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !serveManagedGUIAt(w, r, strings.TrimPrefix(r.URL.Path, "/gui"), root, state, []string{pub}) {
			t.Fatal("managed GUI was not selected")
		}
	}))
	get := func(host, origin, path string, status int, contains string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
		req.Header.Set("Origin", origin)
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		if resp.Code != status || !strings.Contains(resp.Body.String(), contains) {
			t.Fatalf("%s: status %d, body %q, want %d with %q", path, resp.Code, resp.Body.String(), status, contains)
		}
		return resp
	}
	host := "127.0.0.1:8096"
	index := get(host, "", "/gui/nodes/detail", http.StatusOK, currentChunk)
	if index.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(index.Header())
	}
	previous := get(host, "", "/gui/assets/"+oldChunk, http.StatusOK, "previous UI")
	if !strings.Contains(previous.Header().Get("Cache-Control"), "immutable") {
		t.Fatal(previous.Header())
	}
	get(host, "", "/gui/assets/unsigned.js", http.StatusNotFound, "")
	get("other.example", "", "/gui/", http.StatusForbidden, "")
	get(host, "https://other.example", "/gui/", http.StatusForbidden, "")

	write(filepath.Join(current, "gui", "assets", currentChunk), "tampered content")
	get(host, "", "/gui/", http.StatusServiceUnavailable, "MyNet 救援")
	get(host, "", "/gui/assets/"+currentChunk, http.StatusServiceUnavailable, "MyNet 救援")
	write(filepath.Join(current, "gui", "assets", currentChunk), "current UI")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(current, "gui"), 0o777); err != nil {
			t.Fatal(err)
		}
		get(host, "", "/gui/", http.StatusServiceUnavailable, "MyNet 救援")
	}
}
