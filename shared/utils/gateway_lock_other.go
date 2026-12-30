//go:build !linux || android

package utils

func BeginLegacyGatewayWrite() (func(), error) { return func() {}, nil }

func BeginLegacyGatewayAction(string) (func(), error) { return BeginLegacyGatewayWrite() }
