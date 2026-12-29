package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// A buffered wake-up per resource coalesces bursts but preserves a trailing
// read if a write lands while the previous snapshot is still in flight.
func refreshWorker(ctx context.Context, read func()) func() {
	wake := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				read()
			}
		}
	}()
	return func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (a *App) loop(ctx context.Context) {
	node := refreshWorker(ctx, a.refreshOnce)
	accel := refreshWorker(ctx, a.syncAccelMenu)
	mode := refreshWorker(ctx, a.syncUIMode)
	notify := func(kind string) {
		switch kind {
		case "snapshot":
			mode()
			node()
			accel()
		case "mode":
			mode()
		case "runtime":
			node()
			accel()
		case "metrics":
			node()
		}
	}
	go func() {
		for ctx.Err() == nil {
			a.readEvents(ctx, notify)
			if ctx.Err() != nil {
				return
			}
			notify("snapshot") // old daemon or service stopped
			select {
			case <-ctx.Done():
				return
			case <-time.After(reconnectInterval):
			}
		}
	}()
	// Local deadlines still expire even when no network event is expected.
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			a.mu.Lock()
			pending := a.fsm.Busy() && !a.deadline.IsZero()
			expired := a.noticeText != "" && !now.Before(a.noticeUntil)
			if expired {
				a.noticeText = ""
			}
			a.mu.Unlock()
			if pending {
				node()
			}
			if expired {
				a.render()
			}
		}
	}
}

func (a *App) readEvents(parent context.Context, notify func(string)) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	timer := time.AfterFunc(25*time.Second, cancel)
	defer timer.Stop()
	origin := "http://" + a.base
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/api/v1/runtime/events", nil)
	if err != nil {
		return
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Accept", "text/event-stream")
	client := &http.Client{Transport: a.hc.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return
	}
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		timer.Reset(25 * time.Second)
		raw, ok := strings.CutPrefix(scanner.Text(), "data:")
		if !ok {
			continue
		}
		var event struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal([]byte(raw), &event) == nil {
			notify(event.Kind)
		}
	}
}
