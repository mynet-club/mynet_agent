package lifecycle

import (
	"context"
	"time"
)

// Session owns one node generation. Once its identity changes, callbacks
// cannot resume even if the same node is selected again.
type Session struct {
	*Tasks
	valid func() bool
}

func NewSession(parent context.Context, valid func() bool) *Session {
	return &Session{New(parent), valid}
}

func (s *Session) Current() bool {
	if s.Context().Err() != nil {
		return false
	}
	if !s.valid() {
		s.Cancel()
		return false
	}
	return s.Context().Err() == nil
}

// Connected joins catch-up work to both the session and the socket. A lost
// socket cancels this pass only; the next connection starts a fresh pass.
func (s *Session) Connected(conn context.Context, steps ...func(context.Context)) {
	s.Do(func(parent context.Context) {
		ctx, cancel := context.WithCancel(parent)
		defer cancel()
		stop := context.AfterFunc(conn, cancel)
		defer stop()
		for _, step := range steps {
			if conn.Err() != nil || !s.Current() {
				return
			}
			step(ctx)
		}
	})
}

// Heartbeats accepts a coalesced wake-up from hosts with asynchronous stats.
// A passive host does not start this loop.
func (s *Session) Heartbeats(immediate bool, wake <-chan struct{}, beat func(context.Context)) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		if !immediate {
			select {
			case <-s.Context().Done():
				return
			case <-ticker.C:
			case _, ok := <-wake:
				if !ok {
					return
				}
			}
		}
		immediate = false
		if !s.Current() {
			return
		}
		beat(s.Context())
	}
}
