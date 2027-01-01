//go:build !windows && !linux

package mynet

import "runtime"

func applyPCIPv6Guard(g *pcIPv6Guard, enable bool) error {
	return g.apply(runtime.GOOS, enable, func(argv []string, in string) (string, error) { return runProxyFirewall(false, argv, in) })
}
