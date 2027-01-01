//go:build darwin || linux

package detector

import (
	"runtime"
	"testing"
)

func TestNativeDetectorSnapshot(t *testing.T) {
	factory := NewDetectorFactory()
	sys, err := factory.CreateSystemDetector(runtime.GOOS)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sys.DetectSystem(DetectionContext{})
	if err != nil || s.Kernel == "" || s.Uptime <= 0 {
		t.Fatal("system snapshot", err)
	}
	if runtime.GOOS == "darwin" && (s.Version == "" || s.Properties["build"] == "") {
		t.Fatal("macOS version missing")
	}
	routes, err := factory.CreateRoutingDetector(runtime.GOOS, sys)
	if err != nil {
		t.Fatal(err)
	}
	info, err := routes.DetectRouting(DetectionContext{})
	if err != nil || len(info.Interfaces) == 0 {
		t.Fatal("routing snapshot", err)
	}
	if info.Statistics.TotalInterfaces != len(info.Interfaces) || info.Statistics.TotalRoutes != len(info.Routes) {
		t.Fatal("inconsistent statistics")
	}
}
