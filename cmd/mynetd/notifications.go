package main

import "sync"

// One queue per node generation. A reconnect always reconciles, even if
// the gateway has no cursor because it lost the previous connection.
type inboxWake struct {
	wake    chan struct{}
	mu      sync.Mutex
	version string
}

func newInboxWake() *inboxWake { return &inboxWake{wake: make(chan struct{}, 1)} }

func (i *inboxWake) signal() {
	select {
	case i.wake <- struct{}{}:
	default:
	}
}

func (i *inboxWake) events(next func(string, map[string]string)) func(string, map[string]string) {
	return func(name string, data map[string]string) {
		if name != "notify" {
			next(name, data)
			return
		}
		i.mu.Lock()
		defer i.mu.Unlock()
		if v := data["version"]; v != "" && v != i.version {
			i.version = v
			i.signal()
		}
	}
}
