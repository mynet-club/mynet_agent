package bundle

import (
	"context"
	"sync/atomic"
)

// Projection belongs to one session. Hosts serialize Apply with their own
// configuration writers. Cancellation never rolls back an entered operation.
type Projection struct {
	failed  atomic.Bool
	lastErr atomic.Pointer[string]
}

func (p *Projection) Load() bool { return p.failed.Load() }

func (p *Projection) Store(failed bool) {
	p.failed.Store(failed)
	if !failed {
		p.lastErr.Store(nil)
	}
}

func (p *Projection) LastError() string {
	if s := p.lastErr.Load(); s != nil {
		return *s
	}
	return ""
}

func (p *Projection) NeedsApply(updated bool) bool { return updated || p.Load() }

func (p *Projection) Apply(ctx context.Context, apply func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := apply()
	if err == nil {
		err = ctx.Err()
	}
	p.failed.Store(err != nil)
	if err == nil {
		p.lastErr.Store(nil)
	} else if err != context.Canceled {
		msg := err.Error()
		p.lastErr.Store(&msg)
	}
	return err
}
