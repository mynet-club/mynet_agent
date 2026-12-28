//go:build !linux || android

package mynet

import (
	"github.com/mynet-club/mynet_agent/shared/domain"
	"time"
)

func ApplyGatewayRouting(GatewayRoutingPlan) error                   { return domain.ErrPinUnsupported }
func GatewayRoutingAddTargets(string, []string, time.Duration) error { return domain.ErrPinUnsupported }
