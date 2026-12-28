//go:build !windows

package main

import "net"

func isPlatformTunnel(net.Interface) bool { return false }
