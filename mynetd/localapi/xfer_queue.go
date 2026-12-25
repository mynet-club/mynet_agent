//go:build mynet_xfer && cgo

package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Persist only opaque staging IDs and the user's explicit decision. Re-fetch
// authorization on recovery. Never persist tickets, absolute paths or tokens.
func (x *xferService) remember(req xferRequest) error {
	if !xferID.MatchString(req.ID) {
		return errXferInput
	}
	path := filepath.Join(x.root, "queue", req.ID)
	b, _ := json.Marshal(req)
	if writeAtomicFile0600(path, b) != nil {
		return errors.New("无法保存快传任务")
	}
	return nil
}

func (x *xferService) forget(id string) {
	if xferID.MatchString(id) {
		_ = os.Remove(filepath.Join(x.root, "queue", id))
	}
}

func (x *xferService) pending() []xferRequest {
	var pending []xferRequest
	dir := filepath.Join(x.root, "queue")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !xferID.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		var req xferRequest
		if err == nil && json.Unmarshal(data, &req) == nil && req.ID == e.Name() {
			pending = append(pending, req)
		}
	}
	return pending
}

func (x *xferService) pruneStaging(now time.Time) {
	protected := map[string]bool{}
	for _, req := range x.pending() {
		for _, id := range req.Files {
			protected[id] = true
		}
	}
	dir := filepath.Join(x.root, "out")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.IsDir() || !xferUpload.MatchString(e.Name()) || protected[e.Name()] {
			continue
		}
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > 24*time.Hour {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}

// The sender may leave the Friends page while waiting for approval. The daemon
// also restores approved receives when the same user reconnects after restart.
func (s *Server) advanceXfer(stop chan struct{}) {
	x := &s.xfer
	x.mu.Lock()
	if x.stop != stop {
		x.mu.Unlock()
		return
	}
	pending := x.pending()
	if len(pending) == 0 {
		x.mu.Unlock()
		return
	}
	var tasks []xferMap
	if x.native.call(xferMap{"op": "tasks"}, &tasks) != nil {
		x.mu.Unlock()
		return
	}
	active := map[string]string{}
	for _, t := range tasks {
		id, _ := t["session_id"].(string)
		active[id], _ = t["state"].(string)
		switch t["state"] {
		case "completed", "cancelled", "failed":
			x.forget(id)
		}
	}
	x.mu.Unlock()
	for _, req := range pending {
		if state := active[req.ID]; state != "" && state != "pending" {
			continue
		}
		scope, c := currentXferScope()
		if c == nil {
			return
		}
		var rec xferRecord
		if err := s.xferCloud(context.Background(), c, "requests/"+req.ID, &rec); err != nil {
			x.mu.Lock()
			if x.stop == stop {
				if info, e := os.Stat(filepath.Join(x.root, "queue", req.ID)); e == nil && time.Since(info.ModTime()) > time.Hour {
					x.forget(req.ID)
				}
			}
			x.mu.Unlock()
			continue
		}
		x.mu.Lock()
		now, _ := currentXferScope()
		if x.stop != stop || x.scope != scope || scope != now {
			x.mu.Unlock()
			return
		}
		x.advanceRequest(req, rec, active[req.ID] == "pending")
		x.mu.Unlock()
	}
}

func (x *xferService) advanceRequest(req xferRequest, rec xferRecord, waiting bool) {
	if _, err := os.Stat(filepath.Join(x.root, "queue", req.ID)); err != nil {
		return
	}
	switch rec.Status {
	case "expired", "cancelled", "rejected":
		if waiting {
			_ = x.native.call(xferMap{"op": "cancel", "id": req.ID}, nil)
		}
		x.forget(req.ID)
		return
	case "ready", "approved":
		if waiting {
			return
		}
	default:
		return
	}
	op := "accept"
	if len(req.Files) > 0 {
		if rec.Status != "ready" {
			return
		}
		op = "send"
	}
	args := xferMap{"op": op}
	if x.authorize(args, req.ID, rec) != nil {
		return
	}
	if op == "send" {
		files, err := x.files(req.Files)
		if err != nil {
			return
		}
		args["files"] = files
	}
	if err := x.native.call(args, nil); err != nil {
		x.failures[req.ID] = op
		x.forget(req.ID)
	}
}
