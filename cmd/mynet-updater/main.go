package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet"
	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func main() {
	args := os.Args[1:]
	if len(args) == 1 && (args[0] == "--version" || args[0] == "version") {
		fmt.Println("mynet-updater " + upgrade.UpdaterVersionV2)
		return
	}
	tx, err := execute(args)
	if tx.ID != "" || err == nil {
		if e := json.NewEncoder(os.Stdout).Encode(tx); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func execute(args []string) (upgrade.TransactionV2, error) {
	var tx upgrade.TransactionV2
	if len(args) == 0 {
		return tx, errors.New("expected run, install, status, recover or rollback")
	}
	var rootOverride string
	var err error
	args, rootOverride, err = extractRoot(args)
	if err != nil {
		return tx, err
	}
	if rootOverride != "" {
		if err = os.Setenv("MYNET_INSTALL_ROOT", rootOverride); err != nil {
			return tx, err
		}
	}
	root := upgrade.InstallRootV2()
	home := utils.GetMyNetHome()
	executor := upgrade.ExecutorV2{
		Root:   root,
		State:  utils.StateDir(),
		Target: upgrade.HostTargetV2(),
		Keys:   upgrade.TrustedReleasePublicKeys,
		Runtime: upgrade.NewRuntimeV2WithOptions(upgrade.RuntimeOptionsV2{
			Root:         root,
			TunReady:     func() bool { return mynet.UpgradeTunnelReady(home) },
			PostStartGNB: func() error { return mynet.UpgradeReplayRoutes(home) },
			CheckUTC:     func(unit string) error { return mynet.UpgradeUTCHealthy(home, unit) },
		}),
	}
	opts := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "recover":
		boot := opts.Bool("boot", false, "restore the active pointer before services start")
		if err := opts.Parse(args[1:]); err != nil || opts.NArg() != 0 {
			return tx, errors.New("unexpected recover arguments")
		}
		if *boot {
			if os.Geteuid() != 0 {
				return tx, errors.New("boot recovery requires root")
			}
			return executor.RecoverAtBoot()
		}
		return executor.Recover()
	case "status":
		if len(args) != 1 {
			return tx, errors.New("unexpected arguments")
		}

		return upgrade.StatusV2(root)
	case "rollback":
		generation := opts.String("generation", "", "generation to restore")
		key := opts.String("key", "", "idempotency key")
		if err := opts.Parse(args[1:]); err != nil || opts.NArg() != 0 || *generation == "" || *key == "" {
			return tx, errors.New("rollback requires --generation and --key")
		}
		return executor.Rollback(*generation, *key)
	case "migrate":
		file := opts.String("from-file", "", "signed package or packages directory")
		dir := opts.String("from-dir", "", "signed packages directory")
		key := opts.String("key", "", "idempotency key")
		if err := opts.Parse(args[1:]); err != nil || opts.NArg() != 0 || (*file == "") == (*dir == "") {
			return tx, errors.New("migrate requires --from-file or --from-dir")
		}
		path := *file
		if path == "" {
			path = *dir
		}
		files, err := packageFiles(path)
		if err != nil {
			return tx, err
		}
		return executor.MigrateFromLegacy(files, *key)
	case "native-apply":
		dir := opts.String("from-dir", "", "signed packages directory bundled by native installer")
		key := opts.String("key", "", "idempotency key")
		edition := opts.String("edition", "", "edition identifier (mynet|mynet-lite|mynet-openwrt)")
		nativeVer := opts.String("native-version", "", "native installer version")
		installMode := opts.String("install-mode", "", "install mode recorded in receipt")
		owner := opts.String("owner", "", "ownership label (native-installer|opkg|apk)")
		allowDowngrade := opts.Bool("allow-downgrade", false, "explicitly allow downgrading newer packages")
		if err := opts.Parse(args[1:]); err != nil || opts.NArg() != 0 || *dir == "" {
			return tx, errors.New("native-apply requires --from-dir")
		}
		files, err := packageFiles(*dir)
		if err != nil {
			return tx, err
		}
		return executor.ApplyNativeBundle(files, *key, upgrade.NativeApplyOptionsV2{
			AllowDowngrade: *allowDowngrade,
			Edition:        *edition,
			NativeVersion:  *nativeVer,
			InstallMode:    *installMode,
			Owner:          *owner,
		})
	case "install":
		file := opts.String("from-file", "", "signed package or packages directory")
		dir := opts.String("from-dir", "", "signed packages directory")
		key := opts.String("key", "", "idempotency key")
		migrate := opts.Bool("migrate", false, "migrate an existing legacy flat installation")
		if err := opts.Parse(args[1:]); err != nil || opts.NArg() != 0 || (*file == "") == (*dir == "") {
			return tx, errors.New("install requires --from-file or --from-dir")
		}
		path := *file
		if path == "" {
			path = *dir
		}
		files, err := packageFiles(path)
		if err != nil {
			return tx, err
		}
		if *migrate {
			return executor.MigrateFromLegacy(files, *key)
		}
		return executor.Apply(files, nil, nil, *key)
	case "run":
		id := opts.String("plan-id", "", "confirmed plan ID")
		generation := opts.String("generation", "", "expected active generation")
		key := opts.String("key", "", "idempotency key")
		channel := opts.String("channel", "", "release channel")
		product := opts.String("package", "", "logical package")
		if err := opts.Parse(args[1:]); err != nil || opts.NArg() != 0 || *id == "" || *generation == "" || *key == "" {
			return tx, errors.New("run requires --plan-id, --generation and --key")
		}
		if last, err := upgrade.StatusV2(root); err == nil && last.Key == *key && last.Plan == *id && last.Old == *generation {
			if last.Phase == "COMMITTED" {
				return last, nil
			}
			if last.Phase == "ROLLED_BACK" {
				return last, errors.New("upgrade transaction rolled back")
			}
		}
		plan, snapshot, err := mynet.PrepareUpgradePlanV2(upgrade.PlanRequestV2{Channel: *channel, Package: *product})
		if err != nil {
			return tx, err
		}
		if plan.ID != *id || plan.Generation != *generation || !time.Now().Before(plan.ExpiresAt) || (plan.Strategy != "components" && plan.Strategy != "repair") {
			return tx, errors.New("plan changed or is no longer executable")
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
		return executor.Apply(files, &plan, &snapshot, *key)
	default:
		return tx, fmt.Errorf("unknown updater command %q", args[0])
	}
}

func packageFiles(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{path}, nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && (strings.HasSuffix(entry.Name(), ".tgz") || strings.HasSuffix(entry.Name(), ".zip")) {
			files = append(files, filepath.Join(path, entry.Name()))
		}
	}
	if len(files) == 0 {
		return nil, errors.New("no signed packages found")
	}
	slices.Sort(files)
	return files, nil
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

func extractRoot(args []string) ([]string, string, error) {
	parsed := make([]string, 0, len(args))
	root := ""
	for i := 0; i < len(args); i++ {
		if args[i] != "--root" {
			parsed = append(parsed, args[i])
			continue
		}
		if root != "" || i+1 == len(args) || !filepath.IsAbs(args[i+1]) {
			return nil, "", errors.New("--root requires a single absolute path")
		}
		root = args[i+1]
		i++
	}
	if len(parsed) == 0 {
		return nil, "", errors.New("missing updater command")
	}
	return parsed, root, nil
}
