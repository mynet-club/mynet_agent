//go:build linux && !android

package utils

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// Legacy handlers may invoke a second CLI process. Both hold shared leases
// while a gateway transaction requires exclusive ownership.
func BeginLegacyGatewayWrite() (func(), error) {
	return BeginLegacyGatewayAction("intent")
}

// Separate intent edits from the child CLI stages called while the parent
// holds its lease. Two processes changing the same file must never overlap.
func BeginLegacyGatewayAction(action string) (func(), error) {
	switch action {
	case "intent", "apply", "plugin", "dns", "resolver", "retire":
	default:
		return nil, errors.New("unknown gateway operation")
	}
	form, id := ActiveNodeInfo()
	if id == "" {
		return func() {}, nil
	}
	dir, e := NodeRuntimePath(form, id)
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(RunRoot(), 0700); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(RunRoot(), "smart-gateway.lock"), os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		return nil, e
	}
	kind := syscall.LOCK_SH
	if action == "retire" {
		kind = syscall.LOCK_EX
	}
	if e = syscall.Flock(int(f.Fd()), kind|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("REVISION_CONFLICT，网关正在应用配置")
	}
	release, e := lockLegacyAction(filepath.Join(RunRoot(), "smart-gateway-"+action+".lock"))
	if e != nil {
		f.Close()
		return nil, e
	}
	if nowForm, nowID := ActiveNodeInfo(); nowForm != form || nowID != id {
		release()
		f.Close()
		return nil, errors.New("REVISION_CONFLICT，节点已切换")
	}
	b, e := os.ReadFile(filepath.Join(dir, "gateway-intent-v1.json"))
	if !os.IsNotExist(e) {
		if e != nil || legacyGatewayBlocked(b) && !(action == "retire" && gatewayDisabled(b)) {
			release()
			f.Close()
			return nil, errors.New("REVISION_CONFLICT，请在智能网关预览并试用更改")
		}
	}
	return func() { release(); f.Close() }, nil
}

func lockLegacyAction(path string) (func(), error) {
	f, e := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("REVISION_CONFLICT，已有旧配置写入正在执行")
	}
	return func() { f.Close() }, nil
}
func legacyGatewayBlocked(b []byte) bool {
	var j struct {
		Version    int
		Revision   uint64
		Trial      *json.RawMessage
		Projection *json.RawMessage
	}
	return json.Unmarshal(b, &j) != nil || j.Version != 1 || j.Trial != nil || j.Projection != nil || j.Revision != 0
}

// Switching to desktop mode is safe after a confirmed disable, provided
// there is no trial or driver projection still requiring recovery.
func gatewayDisabled(data []byte) bool {
	var j struct {
		Version           int
		Revision          uint64
		Trial, Projection *json.RawMessage
		Active            struct{ Enabled *bool }
	}
	return json.Unmarshal(data, &j) == nil && j.Version == 1 && j.Revision > 0 && j.Trial == nil && j.Projection == nil && j.Active.Enabled != nil && !*j.Active.Enabled
}
