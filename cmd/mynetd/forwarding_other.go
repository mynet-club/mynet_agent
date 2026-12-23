//go:build !darwin && !windows

package main

import "os"

func hostIPv4Forwarding() (int, bool) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return 0, false
	}
	return forwardingFlag(string(data))
}
