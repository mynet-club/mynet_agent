package mynet

import "testing"

func TestBundleDownloadPath(t *testing.T) {
	if got := bundleDownloadPath("3764021915150630", false); got != "/api/v1/nodes/3764021915150630/bundle" {
		t.Fatalf("force=false 路径不符: %s", got)
	}
	if got := bundleDownloadPath("3764021915150630", true); got != "/api/v1/nodes/3764021915150630/bundle?force=1" {
		t.Fatalf("force=true 路径不符: %s", got)
	}
}
