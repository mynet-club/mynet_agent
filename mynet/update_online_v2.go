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
	"path/filepath"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Older updaters reject their own package when replanning. The CLI can
// replace that binary using the same signed transaction, without running it.
func runConfirmedUpdate(action string, req upgrade.ExecuteRequestV2) (json.RawMessage, error) {
	if action != "run" || (req.Package != "" && req.Package != "mynet-updater") {
		return upgrade.RunUpdaterCommandV2(context.Background(), action, req)
	}
	if err := upgrade.ValidateRunRequestV2(req); err != nil {
		return nil, err
	}
	root := upgrade.InstallRootV2()
	e := upgrade.ExecutorV2{Root: root, State: utils.StateDir(), Target: upgrade.HostTargetV2(), Keys: upgrade.TrustedReleasePublicKeys, Runtime: upgrade.NewRuntimeV2(root, nil)}
	tx, err := runOnlinePlan(e, req, true)
	if err != nil && tx.ID == "" {
		return nil, err
	}
	raw, _ := json.Marshal(tx)
	return raw, err
}

// RunOnlinePlanV2 revalidates the confirmed plan before downloading any files.
func RunOnlinePlanV2(executor upgrade.ExecutorV2, req upgrade.ExecuteRequestV2) (upgrade.TransactionV2, error) {
	return runOnlinePlan(executor, req, false)
}

func runOnlinePlan(executor upgrade.ExecutorV2, req upgrade.ExecuteRequestV2, fromCLI bool) (upgrade.TransactionV2, error) {
	var tx upgrade.TransactionV2
	if last, err := upgrade.StatusV2(executor.Root); err == nil && last.Key == req.Key && last.Plan == req.PlanID && last.Old == req.Generation {
		if last.Phase == "COMMITTED" {
			return last, nil
		}
		if last.Phase == "ROLLED_BACK" {
			return last, errors.New("upgrade transaction rolled back")
		}
	}
	plan, snapshot, err := PrepareUpgradePlanV2(upgrade.PlanRequestV2{Channel: req.Channel, Package: req.Package})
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
	if fromCLI && !selfUpdate {
		raw, err := upgrade.RunUpdaterCommandV2(context.Background(), "run", req)
		if decodeErr := json.Unmarshal(raw, &tx); err == nil {
			err = decodeErr
		}
		return tx, err
	}
	temp, err := os.MkdirTemp("", "mynet-update-")
	if err != nil {
		return tx, err
	}
	defer os.RemoveAll(temp)
	files, err := downloadPlan(plan, temp)
	if err != nil {
		return tx, err
	}
	return executor.Apply(files, &plan, &snapshot, req.Key)
}

func downloadPlan(plan upgrade.PlanV2, dir string) ([]string, error) {
	rawBase := os.Getenv("MYNET_APPS_INDEX")
	if rawBase == "" {
		rawBase = "https://ctl.mynet.club"
	}
	base, err := url.Parse(rawBase)
	if err != nil || base.Host == "" || (base.Scheme != "https" && base.Scheme != "http") {
		return nil, errors.New("invalid CTL endpoint")
	}
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if !sameOrigin(base, req.URL) {
			return errors.New("package redirected outside CTL")
		}
		if len(via) >= 3 {
			return errors.New("too many CTL redirects")
		}
		return nil
	}}
	files := make([]string, 0, len(plan.Changes))
	for _, change := range plan.Changes {
		if !upgrade.LogicalPackagesV2[change.Package] || change.Size <= 0 || change.Size > 1<<30 {
			return nil, errors.New("invalid package in plan")
		}
		ext := ".tgz"
		if ref, err := url.Parse(change.URL); err == nil && strings.HasSuffix(ref.Path, ".zip") {
			ext = ".zip"
		}
		file := filepath.Join(dir, change.Package+ext)
		if err := downloadFile(client, base, change.URL, file, change.Size, change.SHA256); err != nil {
			return nil, fmt.Errorf("download %s: %w", change.Package, err)
		}
		if err := downloadFile(client, base, change.SignatureRef, file+".sig", 4096, ""); err != nil {
			return nil, fmt.Errorf("download %s signature: %w", change.Package, err)
		}
		files = append(files, file)
	}
	return files, nil
}

func sameOrigin(base, target *url.URL) bool {
	return target.Scheme == base.Scheme && strings.EqualFold(target.Host, base.Host) && target.User == nil
}

func downloadFile(client *http.Client, base *url.URL, ref, output string, limit int64, digest string) error {
	u, err := base.Parse(ref)
	if err != nil || !sameOrigin(base, u) {
		return errors.New("package URL outside CTL")
	}
	resp, err := client.Get(u.String())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("CTL returned status %d", resp.StatusCode)
	}
	f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if size == 0 || size > limit {
		return errors.New("download size exceeds plan or is empty")
	}
	if digest != "" && (size != limit || hex.EncodeToString(h.Sum(nil)) != digest) {
		return errors.New("package size or digest mismatch")
	}
	return nil
}
