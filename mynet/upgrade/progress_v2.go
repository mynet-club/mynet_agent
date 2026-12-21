package upgrade

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Keep transient download state independent of the crash recovery journal.
type ProgressV2 struct {
	TransactionV2
	Package    string `json:"package,omitempty"`
	Downloaded int64  `json:"downloaded_bytes"`
	Total      int64  `json:"total_bytes"`
	Rate       int64  `json:"speed_bps"`
}

func (p *ProgressV2) Save(root, phase string) error {
	p.Updated = time.Now().UTC()
	p.Phase = phase
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return putAtomicV2(filepath.Join(root, "upgrade-progress.json"), b, 0600)
}
func VisibleStatusV2(root string) (ProgressV2, error) {
	tx, err := StatusV2(root)
	if err != nil {
		return ProgressV2{}, err
	}
	var p ProgressV2
	b, err := os.ReadFile(filepath.Join(root, "upgrade-progress.json"))
	if err != nil || json.Unmarshal(b, &p) != nil || !p.Updated.After(tx.Updated) || (tx.Key == p.Key && tx.Plan == p.Plan && tx.Old == p.Old) {
		return ProgressV2{TransactionV2: tx}, nil
	}
	if p.Phase != "FAILED" && time.Since(p.Updated) > 3*time.Minute {
		p.Phase = "FAILED"
		p.Reason = "后台更新任务已中断，请重试"
	}
	return p, nil
}
func reserveDownload(root string, req ExecuteRequestV2, queue bool) (ProgressV2, func(), error) {
	dir := filepath.Join(root, "downloads")
	var p ProgressV2
	if err := os.MkdirAll(dir, 0700); err != nil {
		return p, nil, err
	}
	unlock, err := LockUpdates(dir)
	if err != nil {
		return p, nil, err
	}
	prev, err := VisibleStatusV2(root)
	if err != nil {
		unlock()
		return p, nil, err
	}
	if prev.Phase == "QUEUED" && (queue || prev.Key != req.Key || prev.Plan != req.PlanID) {
		unlock()
		return p, nil, errors.New("update already queued")
	}
	p.TransactionV2 = TransactionV2{Key: req.Key, Plan: req.PlanID, Old: req.Generation}
	phase := "PREPARING"
	if queue {
		phase = "QUEUED"
	}
	if err = p.Save(root, phase); err != nil {
		unlock()
		return p, nil, err
	}
	return p, unlock, nil
}
func BeginDownloadV2(root string, req ExecuteRequestV2) (ProgressV2, func(), error) {
	return reserveDownload(root, req, false)
}
