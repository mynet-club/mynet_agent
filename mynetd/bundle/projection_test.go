package bundle

import (
	"context"
	"errors"
	"testing"
)

func TestProjectionTracksAndClearsLastError(t *testing.T) {
	var p Projection
	if p.Load() || p.LastError() != "" {
		t.Fatalf("expected clean initial projection")
	}

	boom := errors.New("apply projection failed")
	if err := p.Apply(context.Background(), func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("expected boom error, got %v", err)
	}
	if !p.Load() || !p.NeedsApply(false) {
		t.Fatalf("expected projection marked failed and needing apply")
	}
	if got := p.LastError(); got != boom.Error() {
		t.Fatalf("expected LastError %q, got %q", boom.Error(), got)
	}

	// Context cancellation should not clobber the recorded real error.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.Apply(canceled, func() error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if got := p.LastError(); got != boom.Error() {
		t.Fatalf("expected LastError preserved on canceled ctx, got %q", got)
	}

	// Recovery clears both failed flag and LastError.
	if err := p.Apply(context.Background(), func() error { return nil }); err != nil {
		t.Fatalf("expected clean recovery, got %v", err)
	}
	if p.Load() || p.NeedsApply(false) || p.LastError() != "" {
		t.Fatalf("expected failed=false and empty LastError after recovery, got failed=%v err=%q", p.Load(), p.LastError())
	}
}
