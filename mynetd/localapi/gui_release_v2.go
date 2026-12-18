//go:build linux && embed && !openwrt

package localapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade" // GUARD-OK 只读已安装代、签名与撤销验证，升级执行由独立 updater 负责
	"github.com/mynet-club/mynet_agent/shared/utils"
)

const guiProduct = "mynet-gui"

var (
	guiResources = regexp.MustCompile(`(?:src|href)="/gui/(assets/[^"]+)"`)
	guiChunk     = regexp.MustCompile(`-[A-Za-z0-9_-]{8,}\.[a-zA-Z0-9]+$`)
)

func serveManagedGUI(w http.ResponseWriter, r *http.Request, requestPath string) bool {
	return serveManagedGUIAt(w, r, requestPath, upgrade.InstallRootV2(), utils.StateDir(), upgrade.TrustedReleasePublicKeys)
}

func serveManagedGUIAt(w http.ResponseWriter, r *http.Request, requestPath, root, state string, keys []string) bool {
	if _, err := os.Lstat(filepath.Join(root, "active")); errors.Is(err, fs.ErrNotExist) {
		if hasEmbeddedGUI() {
			return false // Legacy installation still uses its embedded GUI.
		}
		serveGUIRescue(w, r)
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return true
	}
	// The installer owns this directory. Do not follow references out of it
	// or accept a release directory another user can replace.
	if err := protectedGUIPath(root, "active", false); err != nil {
		serveGUIRescue(w, r)
		return true
	}
	gen, err := upgrade.LoadGenerationV2(root)
	rel, ok := gen.Packages[guiProduct]
	if err != nil || !ok || protectedGUIPath(root, filepath.Join("generations", gen.ID+".json"), false) != nil {
		serveGUIRescue(w, r)
		return true
	}
	trust, err := upgrade.LoadIndexTrustV2(state)
	if err != nil {
		serveGUIRescue(w, r)
		return true
	}
	pkg, err := verifyGUIRelease(root, rel, keys, trust)
	if err != nil {
		serveGUIRescue(w, r)
		return true
	}
	name := strings.TrimPrefix(path.Clean("/"+requestPath), "/")
	if name == "" || (!strings.HasPrefix(name, "assets/") && path.Ext(name) == "" && pkg.files["gui/"+name] == "") {
		name = "index.html" // SPA history routes.
	}
	file, err := pkg.read(name)
	chunk := strings.HasPrefix(name, "assets/") && guiChunk.MatchString(name)
	if errors.Is(err, fs.ErrNotExist) && chunk {
		// Only old hashed chunks can cross generations. Never use the old
		// index or try an arbitrary directory supplied by the browser.
		if protectedGUIPath(root, "previous", false) == nil {
			if prev, loadErr := upgrade.LoadPreviousGenerationV2(root); loadErr == nil &&
				protectedGUIPath(root, filepath.Join("generations", prev.ID+".json"), false) == nil {
				if previous, exists := prev.Packages[guiProduct]; exists {
					if old, verifyErr := verifyGUIRelease(root, previous, keys, trust); verifyErr == nil {
						file, err = old.read(name)
					}
				}
			}
		}
	}
	if name == "index.html" && err == nil {
		resources := guiResources.FindAllSubmatch(file, -1)
		if len(resources) == 0 {
			err = errors.New("GUI entry has no local assets")
		}
		for _, match := range resources {
			if _, checkErr := pkg.read(string(match[1])); checkErr != nil {
				err = checkErr
				break
			}
		}
	}
	if err != nil {
		if name != "index.html" && errors.Is(err, fs.ErrNotExist) {
			http.NotFound(w, r)
		} else {
			serveGUIRescue(w, r)
		}
		return true
	}
	if chunk {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(file))
	return true
}

type signedGUI struct {
	root, dir string
	files     map[string]string
}

func verifyGUIRelease(root string, release upgrade.ReleaseV2, keys []string, trust upgrade.IndexTrustV2) (signedGUI, error) {
	manifestPath := filepath.Join(upgrade.ReleaseDirV2(root, guiProduct, release.BuildID), upgrade.PackageManifestFilenameV2)
	rel, err := filepath.Rel(root, manifestPath)
	if err != nil {
		return signedGUI{}, err
	}
	for _, file := range []string{rel, rel + ".sig"} {
		if err := protectedGUIPath(root, file, false); err != nil {
			return signedGUI{}, err
		}
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return signedGUI{}, err
	}
	sig, err := os.ReadFile(manifestPath + ".sig")
	if err != nil {
		return signedGUI{}, err
	}
	sum := sha256.Sum256(raw)
	if release.ManifestSHA256 != hex.EncodeToString(sum[:]) || trust.Artifacts[release.ArchiveSHA256] || trust.Keys[release.Signer] {
		return signedGUI{}, errors.New("untrusted GUI release")
	}
	if err := upgrade.VerifyRawSignatureV2(upgrade.DomainPackageManifestV2, raw, string(sig), keys); err != nil {
		return signedGUI{}, err
	}
	if trust.Keys[strings.Split(strings.TrimSpace(string(sig)), ":")[1]] {
		return signedGUI{}, errors.New("revoked GUI manifest signer")
	}
	m, err := upgrade.ValidatePackageManifestV2Raw(raw)
	if err != nil {
		return signedGUI{}, err
	}
	if m.Package != guiProduct || m.BuildID != release.BuildID || m.Version != release.Version {
		return signedGUI{}, errors.New("GUI manifest does not match installed release")
	}
	if err := upgrade.MatchPackageTargetV2(m.Target, upgrade.HostTargetV2()); err != nil {
		return signedGUI{}, err
	}
	return signedGUI{root: root, dir: filepath.Dir(rel), files: m.Files}, nil
}

func (g signedGUI) read(name string) ([]byte, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrNotExist
	}
	logical := "gui/" + name
	want, ok := g.files[logical]
	if !ok {
		return nil, fs.ErrNotExist
	}
	rel := filepath.Join(g.dir, filepath.FromSlash(logical))
	if err := protectedGUIPath(g.root, rel, false); err != nil {
		return nil, errors.New("GUI payload missing or unprotected")
	}
	raw, err := os.ReadFile(filepath.Join(g.root, rel))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != want {
		return nil, errors.New("GUI payload hash mismatch")
	}
	return raw, nil
}

func protectedGUIPath(root, relative string, dir bool) error {
	verify := func(p string, directory bool) error {
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		infoOS, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (infoOS.Uid != 0 && infoOS.Uid != uint32(os.Geteuid())) ||
			info.Mode().Perm()&0o022 != 0 || info.Mode()&os.ModeSymlink != 0 ||
			(directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
			return errors.New("unprotected GUI path")
		}
		return nil
	}
	if !filepath.IsAbs(root) || !fs.ValidPath(filepath.ToSlash(relative)) {
		return errors.New("invalid GUI path")
	}
	if err := verify(root, true); err != nil {
		return err
	}
	parts := strings.Split(relative, string(os.PathSeparator))
	p := root
	for i, part := range parts {
		p = filepath.Join(p, part)
		if err := verify(p, dir || i < len(parts)-1); err != nil {
			return err
		}
	}
	return nil
}

func serveGUIRescue(w http.ResponseWriter, r *http.Request) {
	body, err := fs.ReadFile(webUIFS(), "rescue.html")
	if err != nil {
		http.Error(w, "GUI unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
