package mynet

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
)

func TestPU16DownloadPlan(t *testing.T) {
	payload := []byte("test package")
	sig := []byte("test detached signature")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pkg.tgz":
			w.Write(payload)
		case "/pkg.tgz.sig":
			w.Write(sig)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	t.Setenv("MYNET_APPS_INDEX", server.URL)
	change := upgrade.ChangeV2{Package: "gnb", URL: "/pkg.tgz", SignatureRef: "/pkg.tgz.sig", SHA256: fmt.Sprintf("%x", sha256.Sum256(payload)), Size: int64(len(payload))}
	plan := upgrade.PlanV2{Changes: []upgrade.ChangeV2{change}}
	dir := t.TempDir()
	paths, err := downloadPlan(plan, dir)
	if err != nil || len(paths) != 1 || paths[0] != filepath.Join(dir, "gnb.tgz") {
		t.Fatalf("%v %v", paths, err)
	}
	raw, err := os.ReadFile(paths[0] + ".sig")
	if err != nil || string(raw) != string(sig) {
		t.Fatalf("detached signature: %v %v", raw, err)
	}
	plan.Changes[0].Size--
	if _, err := downloadPlan(plan, t.TempDir()); err == nil {
		t.Fatal("oversized download accepted")
	}
}

func TestDownloadResume(t *testing.T) {
	for _, status := range []int{200, 206, 416} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "gnb.tgz"), []byte("abc"), 0600); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/sig" {
					fmt.Fprint(w, "signature")
					return
				}
				if r.Header.Get("Range") != "bytes=3-" {
					t.Error("missing range")
				}
				if status == 206 {
					w.Header().Set("Content-Range", "bytes 3-5/6")
					w.WriteHeader(status)
					fmt.Fprint(w, "def")
					return
				}
				w.WriteHeader(status)
				fmt.Fprint(w, "abcdef")
			}))
			defer server.Close()
			t.Setenv("MYNET_APPS_INDEX", server.URL)
			change := upgrade.ChangeV2{Package: "gnb", URL: "/pkg", SignatureRef: "/sig", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("abcdef"))), Size: 6}
			var n int64
			_, err := downloadWithProgress(upgrade.PlanV2{Changes: []upgrade.ChangeV2{change}}, dir, func(_ string, b int64) { n = b })
			if (err != nil) != (status == 416) || status != 416 && n != 6 {
				t.Fatal(n, err)
			}
		})
	}
}
