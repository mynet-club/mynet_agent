//go:build !linux && !darwin && !windows

package mynet

func ifaceStats(string) (int64, int64, int, bool) { return 0, 0, 0, false }
func procUptimeSec(int) int64                     { return 0 }
func readRouteTable() *routeTable                 { return new(routeTable) }
