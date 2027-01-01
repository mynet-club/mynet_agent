package mynet

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllCloudNodesFollowsEveryPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if page == "1" {
			fmt.Fprint(w, `{"success":true,"data":{"nodes":{"data":[{"node_id":"1"}],"last_page":2,"next_page_url":"ignored"}}}`)
			return
		}
		fmt.Fprint(w, `{"success":true,"data":{"nodes":{"data":[{"node_id":"2"}],"last_page":2,"next_page_url":null}}}`)
	}))
	defer srv.Close()

	// 直接构造 client 打 httptest（newBackClient 基址恒为中继，不收 base）
	rows, err := allCloudNodes(&backClient{
		base: strings.TrimRight(srv.URL, "/"), token: "token", hc: http.DefaultClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("want all 2 rows, got %d", len(rows))
	}
}

func TestMobileDeviceMetadata(t *testing.T) {
	if !mobileDeviceMetadata("ios") || !mobileDeviceMetadata("android") || mobileDeviceMetadata("darwin") {
		t.Fatal("unexpected device metadata platform")
	}
}

func TestDeviceHints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/v1/nodes/deviceinfo" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"success":true,"data":{"devices":[{"node_id":"12345678901234567","device_info":{"os_name":"Linux","hardware_model":"OpenWrt","wifi_capable":false,"device_model":"EdgeRouter","public_ip":"unused","local_ips":["192.168.1.2","127.0.0.1","8.8.8.8","fe80::1","invalid"]}},{"node_id":23,"device_info":{"os_name":"Windows"}},{"node_id":42,"device_info":null}]}}`)
	}))
	defer srv.Close()
	first := map[string]any{"node_id": "12345678901234567"}
	second := map[string]any{"node_id": float64(23)}
	hints := addDeviceHints(&backClient{base: srv.URL, hc: http.DefaultClient}, []any{first, second, map[string]any{"node_id": "42"}})
	if got := hints["12345678901234567"]; len(got) != 1 || got[0] != "192.168.1.2" || first["local_ips"] != nil {
		t.Fatal("unsafe LAN projection")
	}
	if first["os_name"] != "Linux" || first["hardware_model"] != "OpenWrt" || first["wifi_capable"] != false || first["device_model"] != "EdgeRouter" || second["os_name"] != "Windows" || first["public_ip"] != nil {
		t.Fatal("incorrect platform projection")
	}
}

func TestScopedLANHints(t *testing.T) {
	d := t.TempDir()
	saveLANHints(d, "123", map[string][]string{"123": {"10.0.0.3"}, "456": {"10.0.0.8"}})
	path := filepath.Join(d, ".lan-123")
	b, err := os.ReadFile(path)
	if err != nil || !strings.HasPrefix(string(b), "123 ") || !strings.HasSuffix(string(b), "\n456 10.0.0.8\n") || strings.Contains(string(b), "10.0.0.3") {
		t.Fatal("wrong LAN scope")
	}
	stat, err := os.Stat(path)
	if err != nil || stat.Mode().Perm()&0077 != 0 {
		t.Fatal("non-private LAN cache")
	}
}
