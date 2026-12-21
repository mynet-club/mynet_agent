package mynet

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
)

func tryUpdateV2(args []string) (code int, handled bool) {
	if len(args) == 0 {
		return 0, false
	}
	if !strings.HasPrefix(args[0], "-") {
		return interactiveUpdate(args), true
	}
	if len(args) == 1 && (args[0] == "--status" || args[0] == "--v2-status") {
		generation, err := upgrade.LoadGenerationV2(upgrade.InstallRootV2())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1, true
		}
		if generation.ID != "" {
			status, err := upgrade.VisibleStatusV2(upgrade.InstallRootV2())
			if err != nil {
				return printUpdaterResult(nil, err), true
			}
			raw, _ := json.Marshal(status)
			if status.Phase == "" {
				raw = []byte("null")
			}
			return printUpdaterResult(raw, nil), true
		}
		if args[0] == "--v2-status" {
			fmt.Println("null")
			return 0, true
		}
		return 0, false
	}
	if args[0] == "--from-file" {
		if len(args) != 2 {
			return 2, true
		}
		return printUpdaterResult(upgrade.InstallFromFileV2(context.Background(), args[1])), true
	}
	action := "run"
	if args[0] == "--rollback" && len(args) > 1 {
		action = "rollback"
		args = args[1:]
	} else {
		explicit := false
		for _, a := range args {
			if a == "--plan-id" || strings.HasPrefix(a, "--plan-id=") {
				explicit = true
				break
			}
		}
		if !explicit {
			return 0, false
		}
	}
	var req upgrade.ExecuteRequestV2
	opts := flag.NewFlagSet("mynet update "+action, flag.ContinueOnError)
	opts.StringVar(&req.PlanID, "plan-id", "", "trusted plan identifier")
	opts.StringVar(&req.Generation, "generation", "", "expected current generation")
	opts.StringVar(&req.Key, "key", "", "idempotency key")
	opts.StringVar(&req.Channel, "channel", "", "release channel")
	opts.StringVar(&req.Package, "package", "", "logical package")
	opts.BoolVar(&req.Confirmed, "confirm", false, "explicitly confirm execution")
	queue := opts.Bool("service-queue", false, "launch outside the daemon service")
	if err := opts.Parse(args); err != nil || opts.NArg() != 0 {
		return 2, true
	}
	if *queue {
		result, err := upgrade.QueueServiceUpgradeV2(context.Background(), action, req)
		if err != nil {
			return printUpdaterResult(nil, err), true
		}
		raw, err := json.Marshal(result)
		return printUpdaterResult(raw, err), true
	}
	return printUpdaterResult(runConfirmedUpdate(action, req)), true
}

func printUpdaterResult(raw json.RawMessage, err error) int {
	if len(raw) > 0 {
		fmt.Fprintln(os.Stdout, string(raw))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
