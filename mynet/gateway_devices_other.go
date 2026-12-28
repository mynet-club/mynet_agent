//go:build !linux || android

package mynet

import (
	"context"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func GatewayLANs(context.Context) ([]string, error) { return nil, domain.ErrPinUnsupported }
func DiscoverGatewayDevices(context.Context, string, []string) ([]domain.GatewayDevice, error) {
	return nil, domain.ErrPinUnsupported
}
