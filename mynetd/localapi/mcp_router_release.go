package localapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade" // GUARD-OK 验签后仅沿用现有受保护的双程序更新
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Re-resolve both signed indexes on apply. Never take a URL, path or hash from
// the caller. Native package ownership and migration are separate operations.
func releaseRouter(series, channel string) (*routerPlan, error) {
	target := upgrade.PackageTargetV2{OS: "openwrt", Arch: "amd64", Libc: "musl", SDKSeries: series}
	bundle := upgrade.IndexScopeV2{Product: "mynet-cli", Channel: channel, Target: target}
	agent := upgrade.IndexScopeV2{Product: "mynet-agent", Channel: channel}
	state := utils.StateDir()
	snap, err := upgrade.FetchIndexSnapshotV2(defaultMCPCTLBaseURL, state, []upgrade.IndexScopeV2{bundle, agent})
	if err != nil {
		return nil, err
	}
	b, _ := snap.Document(bundle)
	a, _ := snap.Document(agent)
	var baseline upgrade.BundleBaselineV2
	var index struct{ Candidates []upgrade.CandidateV2 }
	if json.Unmarshal(b, &baseline) != nil || json.Unmarshal(a, &index) != nil {
		return nil, errors.New("无效的签名发布索引")
	}
	rec := baseline.Recommended[agent.Product]
	for _, c := range index.Candidates {
		if c.Target != target || c.SHA256 != rec.SHA256 || c.ManifestSHA256 != rec.ManifestSHA256 || c.BuildID != rec.BuildID || c.Version != rec.Version || c.Paused || c.Revoked {
			continue
		}
		if !routerVersion.MatchString(c.BuildID) || !routerVersion.MatchString(c.Version) || c.Size <= 0 || c.Size > 32<<20 || c.URL != "/d/mynet-agent/builds/"+c.BuildID+"/pkg.tgz" || c.SignatureRef != c.URL+".sig" {
			break
		}
		return &routerPlan{version: c.Version, release: &routerRelease{scope: agent, target: target, candidate: c, snapshot: snap}}, nil
	}
	return nil, errors.New("签名索引没有匹配的 OpenWrt Agent")
}

type routerRelease struct {
	scope     upgrade.IndexScopeV2
	target    upgrade.PackageTargetV2
	candidate upgrade.CandidateV2
	snapshot  upgrade.IndexSnapshotV2
}

func fetchRouterFile(path string, limit int64) ([]byte, error) {
	client := http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(defaultMCPCTLBaseURL + path)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("官方 Agent 文件不可用")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("官方 Agent 文件读取失败或超限")
	}
	return data, nil
}

func (r *routerRelease) stage() (*upgrade.StagedPackageV2, error) {
	c := r.candidate
	sig, err := fetchRouterFile(c.SignatureRef, 4096)
	if err != nil {
		return nil, err
	}
	data, err := fetchRouterFile(c.URL, c.Size)
	if err != nil {
		return nil, err
	}
	return r.verify(data, strings.TrimSpace(string(sig)))
}
func (r *routerRelease) verify(data []byte, sig string) (*upgrade.StagedPackageV2, error) {
	c := r.candidate
	if int64(len(data)) != c.Size || routerDigest(data) != c.SHA256 || upgrade.VerifyFileBytesSignature(sig, data, upgrade.TrustedReleasePublicKeys) != nil {
		return nil, errors.New("OpenWrt Agent 文件验签失败")
	}
	dir, err := os.MkdirTemp("", "mynet-router-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "pkg.tgz")
	if err = os.WriteFile(path, data, 0600); err != nil {
		return nil, err
	}
	staged, err := upgrade.VerifyAndStagePackageV2(path, upgrade.StagePackageOptionsV2{
		StagingRoot: filepath.Join(utils.StateDir(), "router-staging"), ExpectedArchiveSHA256: c.SHA256, ExpectedTarget: &r.target, ExpectedPackage: r.scope.Product, ExpectedVersion: c.Version, ExpectedBuildID: c.BuildID, ExpectedManifestSHA256: c.ManifestSHA256, CurrentUpdaterVersion: upgrade.UpdaterVersionV2,
	})
	if err != nil {
		return nil, err
	}
	if err = upgrade.CheckCandidateProjectionV2(r.snapshot, r.scope.Channel, staged.Manifest, c.SHA256, c.ManifestSHA256); err != nil {
		staged.Cleanup()
		return nil, err
	}
	for _, s := range []string{sig, staged.Signature} {
		parts := strings.Split(strings.TrimSpace(s), ":")
		if len(parts) != 3 || r.snapshot.CheckActivation(utils.StateDir(), r.scope, c.SHA256, parts[1]) != nil {
			staged.Cleanup()
			return nil, errors.New("OpenWrt Agent 签名或产物已撤销")
		}
	}
	return staged, nil
}
