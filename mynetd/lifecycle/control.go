package lifecycle

import (
	"context"
	"sync"

	"github.com/mynet-club/mynet_agent/mynetd/transport"
)

// Control routes automatic work for one node. Hosts with an offline startup
// pull call Start before running the socket. Embedded hosts first refresh
// on connection, after acquiring control. A passive host runs neither.
type Control struct {
	Session                *Session
	Before, Refresh, After func(context.Context)
	Changed                func()
	Other                  func(string, map[string]string)
	started                chan struct{}
	mu                     sync.Mutex
	pending                bool
}

// Start is called once, before publishing handlers. A failed pull still
// releases catch-up so the next connection can recover it.
func (c *Control) Start(pull func(context.Context)) <-chan struct{} {
	ready := make(chan struct{})
	c.started = ready
	if !c.Session.Go(func(ctx context.Context) {
		defer func() {
			c.mu.Lock()
			pending := c.pending
			c.pending = false
			close(ready)
			c.mu.Unlock()
			if pending && c.Session.Current() {
				c.Changed()
			}
		}()
		if c.Session.Current() {
			pull(ctx)
		}
	}) {
		close(ready)
	}
	return ready
}

func (c *Control) Connected(conn context.Context) {
	c.Session.Connected(conn, func(ctx context.Context) {
		if c.Before != nil {
			c.Before(ctx)
		}
		if c.started != nil {
			select {
			case <-ctx.Done():
			case <-c.started:
			}
		}
	}, c.Refresh, func(ctx context.Context) {
		if c.After != nil {
			c.After(ctx)
		}
	})
}

// Event is on the socket reader. Only enqueue work here, never wait on I/O.
func (c *Control) Event(name string, data map[string]string) {
	if c.Session.Context().Err() != nil {
		return
	}
	switch name {
	case "bundle_changed", "config_changed":
		if c.started != nil {
			c.mu.Lock()
			select {
			case <-c.started:
				c.mu.Unlock()
			default:
				c.pending = true
				c.mu.Unlock()
				return
			}
		}
		c.Changed()
	default:
		if c.Other != nil {
			c.Other(name, data)
		}
	}
}

// Socket binds all automatic callbacks to this generation. Hosts supply
// only the command and result policy.
func (c *Control) Socket(node string, gateways []string, h transport.Handlers, logf func(string, ...any)) (*transport.Client, error) {
	h.OnConnect, h.OnEvent = c.Connected, c.Event
	return transport.New(transport.Config{NodeID: node, Gateways: gateways}, h, logf)
}

// RunControl starts after host ownership is acquired. The owner joins jobs
// outside this call, since the runner may itself be a session task.
func (s *Session) RunControl(client *transport.Client, immediate bool, wake <-chan struct{}, beat func(context.Context)) {
	defer s.Cancel()
	if !s.Current() || !s.Go(func(context.Context) { s.Heartbeats(immediate, wake, beat) }) {
		return
	}
	_ = client.Run(s.Context())
}
