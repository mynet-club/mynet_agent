package main

import (
	"context"
	"testing"
)

func TestP67DisconnectedAfterCommit(t *testing.T) {
	d := &eventDispatcher{logf: func(string, ...any) {}}
	defer d.tasks().Stop()
	ctx, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	d.setBundleSyncer(func(context.Context) (string, error) {
		disconnect()
		return bundleStatusUpdated, nil
	})
	d.catchUpContext(ctx)
	if !d.projectionFailed.NeedsApply(false) {
		t.Fatal("304 would skip pending projection")
	}
}
