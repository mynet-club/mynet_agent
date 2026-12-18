package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	executable := filepath.Join(InstallRootV2(), "bin", "mynet-updater")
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

// QueueServiceUpgradeV2 puts the worker outside mynetd's service cgroup so
// restarting the daemon does not terminate its updater.
func QueueServiceUpgradeV2(ctx context.Context, action string, req ExecuteRequestV2) (map[string]string, error) {
	args, err := updaterArgsV2(action, req)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(req.Key))
	unit := fmt.Sprintf("mynet-update-%x", sum[:12])
	argv := []string{"--quiet", "--collect", "--no-block", "--unit=" + unit}
	for _, key := range []string{"MYNET_HOME", "MYNET_APPS_INDEX", "MYNET_INSTALL_ROOT"} {
		if v := os.Getenv(key); v != "" {
			argv = append(argv, "--setenv="+key+"="+v)
		}
	}
	argv = append(argv, filepath.Join(InstallRootV2(), "bin", "mynet-updater"))
	argv = append(argv, args...)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err = exec.CommandContext(ctx, "/usr/bin/systemd-run", argv...).Run(); err != nil {
		return nil, err
	}
	return map[string]string{"phase": "QUEUED", "unit": unit}, nil
}
