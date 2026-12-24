package lifecycle

import (
	"context"
	"testing"
)

func TestP67SessionBoundaries(t *testing.T) {
	valid := true
	s := NewSession(context.Background(), func() bool { return valid })
	defer s.Stop()
	ctx, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	late := func(context.Context) { t.Fatal("late step ran") }
	s.Connected(ctx, func(pass context.Context) { disconnect(); <-pass.Done() }, late)
	if !s.Current() {
		t.Fatal("socket loss retired the session")
	}
	beats := 0
	wake := make(chan struct{}, 1)
	wake <- struct{}{}
	close(wake)
	s.Heartbeats(false, wake, func(context.Context) { beats++ })
	if beats != 1 {
		t.Fatal(beats)
	}
	s.Connected(context.Background(), func(context.Context) { valid = false }, late)
	valid = true
	if s.Current() || s.Do(late) {
		t.Fatal("retired session reopened")
	}
}
