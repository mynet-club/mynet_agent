package provision

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestEnrollmentValidityWindow(t *testing.T) {
	start := time.Now().Add(25 * time.Millisecond)
	if err := waitForValidity(nil, start); err != nil || time.Now().Before(start) {
		t.Fatalf("returned before validity or failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitForValidity(ctx, time.Now().Add(time.Second)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	if waitForValidity(nil, time.Now().Add(time.Hour)) == nil {
		t.Fatal("large clock offset accepted")
	}
}
