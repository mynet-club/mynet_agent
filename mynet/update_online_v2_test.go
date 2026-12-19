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
