//go:build !android || !cgo

package nodehttp

import "net"

func probeInterfaces() ([]net.Addr, error) { return net.InterfaceAddrs() }
func probeNote(int, int, string)           {}
