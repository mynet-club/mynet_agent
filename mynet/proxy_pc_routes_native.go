//go:build darwin || linux

package mynet

import "github.com/mynet-club/mynet_agent/mynet/detector"

func readPCRoutes() (pcRouteView, error) {
	rows, err := detector.NativeIPv4Routes()
	if err != nil {
		return nil, err
	}
	return pcRoutesFromRows(rows), nil
}

func pcRoutesFromRows(rows []detector.RouteEntry) pcRouteView {
	view := pcRouteView{}
	costs := map[string]int{}
	for _, r := range rows {
		if prev, ok := costs[r.Destination]; ok && prev <= r.Metric {
			continue
		}
		view[r.Destination] = r.Interface
		costs[r.Destination] = r.Metric
	}
	return view
}
