package bundle

import (
	"context"
	"sync/atomic"
)

// Projection belongs to one session. Hosts serialize Apply with their own
// configuration writers. Cancellation never rolls back an entered operation.
type Projection struct{ failed atomic.Bool }

func (p *Projection) Load() bool                   { return p.failed.Load() }
func (p *Projection) Store(failed bool)            { p.failed.Store(failed) }
func (p *Projection) NeedsApply(updated bool) bool { return updated || p.Load() }
func (p *Projection) Apply(ctx context.Context, apply func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := apply()
	if err == nil {
		err = ctx.Err()
	}
	p.Store(err != nil)
	return err
}
