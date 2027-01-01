//go:build !windows && !linux && !darwin

package mynet

import (
	"os/exec"
)

func readPCRoutes() (pcRouteView, error) {
	out, err := exec.Command("netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return nil, err
	}
	return parsePCNetstat(string(out))
}
