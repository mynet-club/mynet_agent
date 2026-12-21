package upgrade

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
)

type ExecuteRequestV2 = upgradeprotocol.ExecuteRequest

// RunUpdaterCommandV2 invokes the independent updater at its installed path.
func RunUpdaterCommandV2(ctx context.Context, action string, req ExecuteRequestV2) (json.RawMessage, error) {
	args, err := updaterArgsV2(action, req)
	if err != nil {
		return nil, err
	}
	return runUpdaterV2(ctx, args)
}

func ValidateRunRequestV2(req ExecuteRequestV2) error {
	_, err := updaterArgsV2("run", req)
	return err
}

func isLowerSHA256V2(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

var updaterRequestID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func updaterArgsV2(action string, req ExecuteRequestV2) ([]string, error) {
	if action != "status" && (!updaterRequestID.MatchString(req.Key) || !contractBuildID.MatchString(req.Generation)) {
		return nil, fmt.Errorf("invalid generation or idempotency key")
	}
	if req.Channel != "" && req.Channel != "stable" && req.Channel != "beta" && req.Channel != "dev" || req.Package != "" && !LogicalPackagesV2[req.Package] {
		return nil, fmt.Errorf("invalid channel or package")
	}
	var args []string
	switch action {
	case "status":
		args = []string{"status"}
	case "run":
		if !isLowerSHA256V2(req.PlanID) || !req.Confirmed {
			return nil, fmt.Errorf("plan_id, idempotency_key and explicit confirmation are required")
		}
		args = []string{"run", "--plan-id", req.PlanID, "--generation", req.Generation, "--key", req.Key}
		if req.Channel != "" {
			args = append(args, "--channel", req.Channel)
		}
		if req.Package != "" {
			args = append(args, "--package", req.Package)
		}
	case "rollback":
		if req.Generation == "" || req.Key == "" || !req.Confirmed {
			return nil, fmt.Errorf("generation, idempotency_key and explicit confirmation are required")
		}
		args = []string{"rollback", "--generation", req.Generation, "--key", req.Key}
	default:
		return nil, fmt.Errorf("unsupported updater action")
	}
	return args, nil
}

// InstallFromFileV2 is a CLI-only local import. The updater validates the archives.
func InstallFromFileV2(ctx context.Context, path string) (json.RawMessage, error) {
	return runUpdaterV2(ctx, []string{"install", "--from-file", path})
}

func runUpdaterV2(ctx context.Context, args []string) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	executable := filepath.Join(InstallRootV2(), "bin", platformExecutableNameV2("mynet-updater"))
	cmd := exec.CommandContext(ctx, executable, args...)
	raw, err := cmd.Output()
	if json.Valid(raw) {
		return json.RawMessage(raw), err
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("updater returned no JSON result")
}

// QueueServiceUpgradeV2 puts the worker outside mynetd's service supervisor so
// restarting the daemon does not terminate its updater.
func QueueServiceUpgradeV2(ctx context.Context, action string, req ExecuteRequestV2) (map[string]string, error) {
	args, err := updaterArgsV2(action, req)
	if err != nil {
		return nil, err
	}
	executable := filepath.Join(InstallRootV2(), "bin", platformExecutableNameV2("mynet-updater"))
	if action == "run" {
		root := InstallRootV2()
		progress, unlock, err := reserveDownload(root, req, true)
		if err != nil {
			return nil, err
		}
		unlock()
		defer func() {
			if err != nil {
				progress.Reason = "无法启动后台更新服务"
				_ = progress.Save(root, "FAILED")
			}
		}()

		// Run the same confirmed CLI path outside the service. Do not queue it again.
		executable = filepath.Join(InstallRootV2(), "bin", "mynet")
		if runtime.GOOS == "windows" {
			executable = filepath.Join(InstallRootV2(), "current", "bin", "mynet.exe")
		}
		args = append([]string{"update"}, args[1:]...)
		args = append(args, "--confirm")
		var result map[string]string
		result, err = queueServiceUpgradePlatformV2(ctx, executable, action, req, args)
		return result, err
	}
	return queueServiceUpgradePlatformV2(ctx, executable, action, req, args)
}
