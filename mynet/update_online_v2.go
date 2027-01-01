package mynet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// A standalone updater upgrade leaves the CLI and daemon on their previous
// generation of code. Never lend the old engine the new binary's capabilities.
// Verify the installed entry against the active signed release before executing it.
func newerUpdater(root, embedded string) (bool, error) {
	g, err := upgrade.LoadGenerationV2(root)
	if err != nil {
		return false, err
	}
	const name = "mynet-updater"
	rel, ok := g.Packages[name]
	if !ok {
		return false, nil // legacy bootstrap
	}
	cmp, err := upgrade.CompareVersionsV2(rel.Version, embedded)
	if err != nil || cmp <= 0 {
		return false, err
	}
	local := checkInstalledPlanPackage(root, name, rel)
	if local.Problem != "" {
		return false, errors.New(local.Problem)
	}
	entry := "bin/" + name
	if runtime.GOOS == "windows" {
		entry += ".exe"
	}
	path := filepath.Join(root, filepath.FromSlash(entry))
	sum, err := planFileSHA256(path)
	if err != nil || sum != local.Manifest.Files[entry] {
		return false, errors.New("installed updater differs from active signed package")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, path, "--version").Output()
	if err != nil {
		return false, fmt.Errorf("check installed updater version: %w", err)
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	if strings.TrimSpace(line) != name+" "+rel.Version {
		return false, errors.New("installed updater version differs from active signed package")
	}
	return true, nil
}

func runConfirmedUpdate(action string, req upgrade.ExecuteRequestV2) (json.RawMessage, error) {
	if action != "run" {
		return upgrade.RunUpdaterCommandV2(context.Background(), action, req)
	}
	if err := upgrade.ValidateRunRequestV2(req); err != nil {
		return nil, err
	}
	root := upgrade.InstallRootV2()
	// Delegate before reserving the download lock. The independent updater
	// revalidates the exact plan, generation and key and calls RunOnlinePlanV2
	// directly, without recursing through this CLI entry point.
	newer, err := newerUpdater(root, upgrade.UpdaterVersionV2)
	if err != nil {
		return nil, err
	}
	if newer {
		return upgrade.RunUpdaterCommandV2(context.Background(), action, req)
	}
	home := utils.GetMyNetHome()
	e := upgrade.ExecutorV2{Root: root, State: utils.StateDir(), Target: upgrade.HostTargetV2(), Keys: upgrade.TrustedReleasePublicKeys, Runtime: upgrade.NewRuntimeV2WithOptions(upgrade.RuntimeOptionsV2{Root: root, DNSHook: UpgradeDNSHook, TunReady: func() bool { return UpgradeTunnelReady(home) }, PostStartGNB: func() error { return UpgradeReplayRoutes(home) }, CheckUTC: func(unit string) error { return UpgradeUTCHealthy(home, unit) }})}
	tx, err := RunOnlinePlanV2(e, req)
	if err != nil && tx.ID == "" {
		return nil, err
	}
	raw, _ := json.Marshal(tx)
	return raw, err
}

// RunOnlinePlanV2 revalidates the confirmed plan before downloading any files.
func RunOnlinePlanV2(executor upgrade.ExecutorV2, req upgrade.ExecuteRequestV2) (tx upgrade.TransactionV2, resultErr error) {
	if last, err := upgrade.StatusV2(executor.Root); err == nil && last.Key == req.Key && last.Plan == req.PlanID && last.Old == req.Generation {
		if last.Phase == "COMMITTED" {
			return last, nil
		}
		if last.Phase == "ROLLED_BACK" {
			return last, errors.New("upgrade transaction rolled back")
		}
	}
	progress, unlock, err := upgrade.BeginDownloadV2(executor.Root, req)
	if err != nil {
		return tx, err
	}
	defer unlock()
	defer func() {
		if resultErr != nil {
			progress.Reason = resultErr.Error()
			_ = progress.Save(executor.Root, "FAILED")
		}
	}()
	plan, snapshot, err := prepareUpgradePlanV2(upgrade.PlanRequestV2{Channel: req.Channel, Package: req.Package}, req.PlanID)
	if err != nil {
		return tx, err
	}
	if plan.ID != req.PlanID || plan.Generation != req.Generation || !time.Now().Before(plan.ExpiresAt) || (plan.Strategy != "components" && plan.Strategy != "repair") {
		return tx, errors.New("plan changed or is no longer executable")
	}
	selfUpdate := len(plan.Changes) == 1 && plan.Changes[0].Package == "mynet-updater"
	if req.Package == "mynet-updater" && !selfUpdate {
		return tx, errors.New("expected standalone updater plan")
	}
	cache := filepath.Join(executor.Root, "downloads")
	// The download lock protects other active workers from eviction.
	entries, _ := os.ReadDir(cache)
	for _, entry := range entries {
		if !entry.IsDir() || len(entry.Name()) != 64 || entry.Name() == plan.ID {
			continue
		}
		if st, err := entry.Info(); err == nil && time.Since(st.ModTime()) > 7*24*time.Hour {
			_ = os.RemoveAll(filepath.Join(cache, entry.Name()))
		}
	}
	temp := filepath.Join(cache, plan.ID)
	if err := os.MkdirAll(temp, 0700); err != nil {
		return tx, err
	}
	progress.Total = plan.DownloadSize
	last := time.Now()
	var previous int64 = -1
	files, err := downloadWithProgress(plan, temp, func(pkg string, n int64) {
		elapsed := time.Since(last)
		if previous >= 0 && elapsed < 500*time.Millisecond && n != progress.Total && pkg == progress.Package {
			return
		}
		progress.Rate = 0
		if previous >= 0 && n > previous && elapsed > 0 {
			progress.Rate = int64(float64(n-previous) / elapsed.Seconds())
		}
		previous = n
		last = time.Now()
		progress.Package = pkg
		progress.Downloaded = n
		_ = progress.Save(executor.Root, "DOWNLOADING")
	})
	if err != nil {
		return tx, err
	}
	_ = progress.Save(executor.Root, "VERIFYING")
	tx, resultErr = executor.Apply(files, &plan, &snapshot, req.Key)
	if resultErr == nil {
		_ = os.RemoveAll(temp)
	}
	return tx, resultErr
}

func downloadPlan(plan upgrade.PlanV2, dir string) ([]string, error) {
	return downloadWithProgress(plan, dir, func(string, int64) {})
}
func downloadWithProgress(plan upgrade.PlanV2, dir string, report func(string, int64)) ([]string, error) {
	rawBase := os.Getenv("MYNET_APPS_INDEX")
	if rawBase == "" {
		rawBase = "https://ctl.mynet.club"
	}
	base, err := url.Parse(rawBase)
	if err != nil || base.Host == "" || (base.Scheme != "https" && base.Scheme != "http") {
		return nil, errors.New("invalid CTL endpoint")
	}
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if !sameOrigin(base, req.URL) {
			return errors.New("package redirected outside CTL")
		}
		if len(via) >= 3 {
			return errors.New("too many CTL redirects")
		}
		return nil
	}}
	files := make([]string, 0, len(plan.Changes))
	var done int64
	for _, change := range plan.Changes {
		if !upgrade.LogicalPackagesV2[change.Package] || change.Size <= 0 || change.Size > 1<<30 {
			return nil, errors.New("invalid package in plan")
		}
		ext := ".tgz"
		if ref, err := url.Parse(change.URL); err == nil && strings.HasSuffix(ref.Path, ".zip") {
			ext = ".zip"
		}
		file := filepath.Join(dir, change.Package+ext)
		if err := downloadFile(client, base, change.URL, file, change.Size, change.SHA256, func(n int64) { report(change.Package, done+n) }); err != nil {
			return nil, fmt.Errorf("download %s: %w", change.Package, err)
		}
		if err := downloadFile(client, base, change.SignatureRef, file+".sig", 4096, "", func(int64) {}); err != nil {
			return nil, fmt.Errorf("download %s signature: %w", change.Package, err)
		}
		done += change.Size
		files = append(files, file)
	}
	return files, nil
}

func sameOrigin(base, target *url.URL) bool {
	return target.Scheme == base.Scheme && strings.EqualFold(target.Host, base.Host) && target.User == nil
}

func downloadFile(client *http.Client, base *url.URL, ref, output string, limit int64, digest string, report func(int64)) error {
	u, err := base.Parse(ref)
	if err != nil || !sameOrigin(base, u) {
		return errors.New("package URL outside CTL")
	}
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Second << (attempt - 1))
		}
		var offset int64
		if st, e := os.Stat(output); digest != "" && e == nil && st.Size() <= limit {
			offset = st.Size()
		}
		report(offset)
		if offset < limit {
			retry, e := readPackage(client, u.String(), output, offset, limit, digest != "", report)
			if e != nil {
				err = e
				if retry {
					continue
				}
				return e
			}
		}
		if digest == "" {
			return nil
		}
		f, e := os.Open(output)
		if e != nil {
			return e
		}
		h := sha256.New()
		n, e := io.Copy(h, f)
		f.Close()
		if e != nil {
			return e
		}
		if n == limit && hex.EncodeToString(h.Sum(nil)) == digest {
			return nil
		}
		_ = os.Remove(output)
		return errors.New("package size or digest mismatch")
	}
	return err
}

// Bound inactivity instead of total transfer time. A server ignoring Range
// must replace the partial file, never append a second copy.
func readPackage(client *http.Client, address, output string, offset, limit int64, exact bool, report func(int64)) (bool, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	timer := time.AfterFunc(45*time.Second, cancel)
	defer timer.Stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	resp, err := client.Do(req)
	if err != nil {
		return true, errors.New("CTL download interrupted or timed out")
	}
	defer resp.Body.Close()
	flags := os.O_CREATE | os.O_WRONLY
	switch resp.StatusCode {
	case http.StatusOK:
		offset = 0
		flags |= os.O_TRUNC
	case http.StatusRequestedRangeNotSatisfiable:
		_ = os.Remove(output)
		return false, errors.New("CTL rejected partial download, retry from start")
	case http.StatusPartialContent:
		if offset == 0 || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", offset, limit-1, limit) {
			_ = os.Remove(output)
			return false, errors.New("invalid CTL resume range")
		}
		flags |= os.O_APPEND
	default:
		return resp.StatusCode >= 500 || resp.StatusCode == 408 || resp.StatusCode == 429, fmt.Errorf("CTL returned status %d", resp.StatusCode)
	}
	f, err := os.OpenFile(output, flags, 0600)
	if err != nil {
		return false, err
	}
	defer f.Close()
	buf := make([]byte, 64*1024)
	for {
		n, e := resp.Body.Read(buf)
		if n > 0 {
			timer.Reset(45 * time.Second)
			offset += int64(n)
			if offset > limit {
				f.Close()
				_ = os.Remove(output)
				return false, errors.New("download exceeds size limit")
			}
			if _, err = f.Write(buf[:n]); err != nil {
				return false, err
			}
			report(offset)
		}
		if e != nil {
			if e != io.EOF || offset == 0 || (exact && offset != limit) {
				return true, errors.New("incomplete CTL download")
			}
			return false, f.Close()
		}
	}
}
