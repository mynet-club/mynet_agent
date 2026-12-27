//go:build linux || darwin

package mynet

import (
	"context"
	"os"
	"path/filepath"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/mynet/utc/endpoint"
	"github.com/mynet-club/mynet_agent/mynet/utc/session"
	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// EmbeddedRuntime owns the Agent side only. The host owns native start/stop.
// The zero value can be reused across reconnects but must not be copied.
type EmbeddedRuntime struct{ owner session.Owner }

type EmbeddedLaunch struct {
	History    bool
	Paused     bool   // explicit Android pause, never inferred from an unavailable service
	ConfigPath string // empty only for a successful ordinary launch
	Generation uint64
}

type embeddedIdentity struct{ account, tenant, node, dir string }

// Read without migrating files, creating directories or changing CLI diagnostics.
// Token rotation alone must not invalidate a running session.
func activeEmbeddedIdentity() (embeddedIdentity, error) {
	var zero embeddedIdentity
	if os.Getenv("MYNET_HOME") == "" {
		return zero, session.ErrUnavailable
	}
	raw, err := os.ReadFile(filepath.Join(confDir(), "mode.json"))
	if err != nil {
		return zero, session.ErrUnavailable
	}
	mode, err := domain.DecodeModeFile(raw)
	if err != nil || mode.Mode != domain.ModeOnline {
		return zero, session.ErrUnavailable
	}
	c := creds.LoadCredential()
	if c == nil || c.UserID == "" || c.Token == "" || c.TenantID != mode.Active.TenantID {
		return zero, session.ErrUnavailable
	}
	dir, err := utils.NodeRuntimePath(utils.NodeFormOnline, mode.Active.NodeID)
	if err != nil {
		return zero, session.ErrUnavailable
	}
	return embeddedIdentity{c.UserID, c.TenantID, mode.Active.NodeID, dir}, nil
}

// ActiveEmbeddedUTC binds both settings and subsequent writes to the same user.
// Account is an identity discriminator, not a credential or grant.
func ActiveEmbeddedUTC() (EmbeddedUTC, error) {
	// A running worker tolerates token rotation and same-identity mode
	// rewrites. Prepare separately pins its node directory and generation.
	return activeUTC(context.Background(), func() bool { return true })
}

func ActiveEmbeddedUTCContext(ctx context.Context) (EmbeddedUTC, error) {
	// Only a settings transaction must reject an intervening mode rewrite,
	// including A -> B -> A before a delayed HTTP response.
	return activeUTC(ctx, utils.PinMode())
}

func activeUTC(ctx context.Context, currentMode func() bool) (EmbeddedUTC, error) {
	id, err := activeEmbeddedIdentity()
	if err != nil {
		return EmbeddedUTC{}, err
	}
	if ctx.Err() != nil || !currentMode() {
		return EmbeddedUTC{}, session.ErrUnavailable
	}
	return EmbeddedUTC{ctx: ctx, Account: id.account, Tenant: id.tenant, Node: id.node, Dir: id.dir, Current: func() bool {
		now, e := activeEmbeddedIdentity()
		return ctx.Err() == nil && currentMode() && e == nil && now == id
	}}, nil
}

// Inspect only paths below the app home. A dangling link is not absence.
func embeddedConfig(dir string) (string, error) {
	folder := filepath.Join(dir, "utc")
	fi, err := os.Lstat(folder)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil || !fi.IsDir() {
		return "", session.ErrUnavailable
	}
	path := filepath.Join(folder, "utcd.conf")
	fi, err = os.Lstat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil || !fi.Mode().IsRegular() {
		return "", session.ErrUnavailable
	}
	return path, nil
}

// Prepare checks launcher history even on hosts built without embedded utcd.
// Never interpret an error or missing capability as permission for direct mode.
func (r *EmbeddedRuntime) Prepare(dir, boot string, managed, capable bool) (EmbeddedLaunch, error) {
	return r.prepare(dir, boot, managed, capable, false)
}

// PrepareAndroid recognizes only the explicit pause written after SetEnabled(false).
// Other hosts keep their existing launch contract.
func (r *EmbeddedRuntime) PrepareAndroid(dir, boot string, managed, capable bool) (EmbeddedLaunch, error) {
	return r.prepare(dir, boot, managed, capable, true)
}

func (r *EmbeddedRuntime) prepare(dir, boot string, managed, capable, allowPause bool) (EmbeddedLaunch, error) {
	var plan EmbeddedLaunch
	home := os.Getenv("MYNET_HOME")
	if home == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return plan, session.ErrUnavailable
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return plan, session.ErrUnavailable
	}
	if !embeddedUTCChange.TryLock() {
		return plan, session.ErrUnavailable
	}
	defer embeddedUTCChange.Unlock()
	d := driver.GNBDriver{ConfDir: dir}
	history, err := d.EmbeddedUTCRequired()
	plan.History = history
	if err != nil || (history && !managed) {
		return plan, session.ErrUnavailable
	}
	path, err := embeddedConfig(dir)
	if err != nil {
		return plan, err
	}
	if path == "" {
		if history || managed {
			return plan, session.ErrUnavailable
		}
		return plan, nil
	}
	if !capable {
		return plan, session.ErrUnavailable
	}
	m, err := ActiveEmbeddedUTC()
	if err != nil || m.Dir != dir {
		return plan, session.ErrUnavailable
	}
	// Reject redirected parents before endpoint code reads any configuration.
	for _, p := range []string{filepath.Join(home, "conf"), filepath.Dir(dir), dir} {
		if fi, e := os.Lstat(p); e != nil || !fi.IsDir() {
			return plan, session.ErrUnavailable
		}
	}
	if allowPause && m.Current() {
		marker := filepath.Join(dir, "utc", "paused")
		if fi, e := os.Lstat(marker); e == nil {
			if !fi.Mode().IsRegular() || fi.Size() != 2 {
				return plan, session.ErrUnavailable
			}
			raw, e := os.ReadFile(marker)
			cfg, parseErr := endpoint.ParseConfig(path)
			if e != nil || string(raw) != "1\n" || parseErr != nil || cfg.StateDir != endpoint.EmbeddedStateDir(dir, m.Tenant) || len(cfg.Peers) != 1 || !m.Current() {
				return plan, session.ErrUnavailable
			}
			plan.Paused = true
			return plan, nil
		} else if !os.IsNotExist(e) {
			return plan, session.ErrUnavailable
		}
	}
	original, err := os.Stat(dir)
	if err != nil {
		return plan, session.ErrUnavailable
	}
	current := func() bool {
		fi, e := os.Lstat(dir)
		if e != nil || !fi.IsDir() || !os.SameFile(fi, original) || !m.Current() {
			return false
		}
		live, e := embeddedConfig(dir)
		return e == nil && live == path
	}
	gen, err := r.owner.Start(current, func() (session.Worker, error) {
		worker, e := endpoint.PrepareEmbedded(dir, m.Tenant, boot)
		if e != nil {
			return nil, e
		}
		return &embeddedWorker{EmbeddedSync: worker}, nil
	})
	if err != nil {
		return plan, err
	}
	plan.Generation, plan.ConfigPath = gen, path
	return plan, nil
}

type embeddedWorker struct {
	*endpoint.EmbeddedSync
	applied bool
}

func (w *embeddedWorker) Poll(running bool) session.Result {
	ready, err := w.Tick(running)
	result := session.Result{Stage: w.Stage}
	switch {
	case ready && err == nil:
		w.applied = true
		result.State = session.Ready
	case err == nil:
		result.State = session.Waiting // published, awaiting matching GNB acknowledgment
	case !w.applied && (w.Stage == 3 || w.Stage == 4):
		result.State = session.Waiting // startup only: lease/bridge may not yet exist
	}
	return result
}

func (r *EmbeddedRuntime) Tick(gen uint64, running bool) session.Result {
	return r.owner.Tick(gen, running)
}
func (r *EmbeddedRuntime) Stop(gen uint64) { r.owner.Stop(gen) }
