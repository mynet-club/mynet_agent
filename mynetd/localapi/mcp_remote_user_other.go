//go:build !unix

package localapi

import (
	"os/exec"
	"strings"
)

func resolveLocalExecUser(explicit string) (string, error) {
	return strings.TrimSpace(explicit), nil
}

func applyLocalExecUser(_ *exec.Cmd, explicit string) (string, error) {
	return strings.TrimSpace(explicit), nil
}
