package localapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

type notificationCache struct {
	mu                 sync.Mutex
	node, tenant, user string
	raw                json.RawMessage
	current            func() bool
	received           time.Time
}

// UpdateNotifications is called only by a successful signed HTTP heartbeat.
func (s *Server) UpdateNotifications(node string, raw json.RawMessage, current func() bool) {
	var scope struct {
		Node   string `json:"node_id"`
		User   string `json:"user_id"`
		Tenant string `json:"tenant_id"`
	}
	if len(raw) > 32768 || json.Unmarshal(raw, &scope) != nil || scope.Node != node || node == "" || scope.User == "" || scope.Tenant == "" {
		return
	}
	c := &s.notifications
	c.mu.Lock()
	defer c.mu.Unlock()
	if !current() {
		return
	}
	changed := !bytes.Equal(raw, c.raw) || time.Since(c.received) > 90*time.Second
	c.node, c.tenant, c.user, c.current, c.received = node, scope.Tenant, scope.User, current, time.Now()
	c.raw = bytes.Clone(raw)
	if changed {
		s.runtimeReads.invalidate()
	}
}

func (c *notificationCache) snapshot(wizard map[string]any, node any) json.RawMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, _ := node.(map[string]any)
	if c.current == nil || !c.current() || time.Since(c.received) > 90*time.Second || wizard["logged_in"] != true ||
		fmt.Sprint(n["node_id"]) != c.node || fmt.Sprint(wizard["user_id"]) != c.user || fmt.Sprint(wizard["tenant_id"]) != c.tenant {
		return nil
	}
	return c.raw
}
