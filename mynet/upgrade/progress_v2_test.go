package upgrade

import (
	"path/filepath"
	"testing"
	"time"
)

func TestProgressPrecedence(t *testing.T) {
	root := t.TempDir()
	req := ExecuteRequestV2{Key: "req", PlanID: "plan", Generation: "old"}
	p, u, e := reserveDownload(root, req, true)
	if e != nil {
		t.Fatal(e)
	}
	u()
	if _, _, e = reserveDownload(root, req, true); e == nil {
		t.Fatal("duplicate queue")
	}
	p, u, e = BeginDownloadV2(root, req)
	if e != nil {
		t.Fatal(e)
	}
	defer u()
	p.Downloaded = 123
	if e = p.Save(root, "DOWNLOADING"); e != nil {
		t.Fatal(e)
	}
	if got, e := VisibleStatusV2(root); e != nil || got.Downloaded != 123 {
		t.Fatal(got, e)
	}
	tx := p.TransactionV2
	tx.Phase = "ROLLED_BACK"
	tx.Updated = time.Now()
	if e = saveJSONV2(filepath.Join(root, "transaction.json"), tx); e != nil {
		t.Fatal(e)
	}
	if e = p.Save(root, "FAILED"); e != nil {
		t.Fatal(e)
	}
	if got, e := VisibleStatusV2(root); e != nil || got.Phase != "ROLLED_BACK" {
		t.Fatal(got, e)
	}
}
