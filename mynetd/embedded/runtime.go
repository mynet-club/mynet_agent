// Package embedded runs the MyNet node control plane inside a host process.
// The host supplies platform facts and the executor. It owns the VPN itself.
package embedded

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd/bundle"
	"github.com/mynet-club/mynet_agent/mynetd/commands"
	"github.com/mynet-club/mynet_agent/mynetd/lifecycle"
	"github.com/mynet-club/mynet_agent/mynetd/nodehttp"
	"github.com/mynet-club/mynet_agent/mynetd/transport"
	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

var ErrInactive = errors.New("no current embedded node session")

type Config struct {
	// EnterControl coordinates automatic workers across processes. It must
	// respect cancellation. Release is called after all session jobs exit.
	EnterControl                    func(context.Context) (release func(), err error)
	Shared                          func() (SharedState, error)
	DeviceName, Platform, Interface string
	// Apply is synchronous. It must not reenter lifecycle operations.
	Apply func() error
	// LockProjection optionally coordinates writers in separate host processes.
	// The returned release function covers revalidation, replacement and Apply.
	LockProjection func(context.Context) (func(), error)
}

type Status struct {
	Generation                     uint64
	Account, Tenant, Node, Gateway string
	Connected, HeartbeatOK         bool
	LastHeartbeatAt                int64
	ObservedIP, LastError          string
	GatewayError, ConfigError      string
	BundleRevision                 int64
	VPN                            VPNStats
}

type scope struct {
	shared                                  SharedState
	home, cache, account, tenant, node, dir string
	gateways                                []string
}

func readMode(home string) (*domain.ModeFile, error) {
	if !filepath.IsAbs(home) {
		return nil, ErrInactive
	}
	raw, err := os.ReadFile(filepath.Join(home, "conf", "mode.json"))
	if err != nil {
		return nil, err
	}
	return domain.DecodeModeFile(raw)
}

func resolve() (scope, error) {
	var v scope
	v.home = os.Getenv("MYNET_HOME")
	m, err := readMode(v.home)
	if err != nil || m.Mode != domain.ModeOnline {
		return v, ErrInactive
	}
	v.cache = utils.VarDirPath()
	v.node, v.tenant = m.Active.NodeID, m.Active.TenantID
	v.dir, err = utils.NodeRuntimePath(utils.NodeFormOnline, v.node)
	if err != nil {
		return v, ErrInactive
	}
	if c := creds.LoadCredential(); c != nil {
		if c.Token == "" || c.UserID == "" || c.TenantID != v.tenant {
			return v, ErrInactive
		}
		v.account = c.UserID
	} else if _, e := os.Lstat(filepath.Join(v.home, "conf", "credential.json")); !os.IsNotExist(e) {
		// No user credential is valid for a token-claimed node. A damaged one is not.
		return v, ErrInactive
	}
	v.gateways, _, err = utils.ResolveGateways()
	if err != nil || len(v.gateways) == 0 {
		return v, ErrInactive
	}
	return v, nil
}

func (v scope) equal(o scope) bool {
	return v.shared == o.shared && v.home == o.home && v.cache == o.cache && v.account == o.account && v.tenant == o.tenant && v.node == o.node && v.dir == o.dir && slices.Equal(v.gateways, o.gateways)
}

// Runtime is reusable after Stop. Only lifecycle calls take life. Session
// workers never take it, so cancellation can join them without lock inversion.
type Runtime struct {
	life    sync.Mutex
	cfg     Config
	active  atomic.Pointer[session]
	next    uint64
	cancel  context.CancelFunc
	watched chan struct{}
	wake    chan struct{}
}

func (r *Runtime) Start(cfg Config) error {
	r.life.Lock()
	defer r.life.Unlock()
	if r.cancel != nil {
		return errors.New("embedded runtime already started")
	}
	if cfg.Apply == nil {
		return errors.New("missing bundle executor")
	}
	if cfg.Platform == "" {
		cfg.Platform = runtime.GOOS
	}
	r.cfg = cfg
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.watched = make(chan struct{})
	r.wake = make(chan struct{}, 1)
	r.reconcile()
	go r.watch(ctx, r.watched)
	return nil
}

// triggerReconcile wakes watch without acquiring r.life, keeping session workers lock-free.
func (r *Runtime) triggerReconcile() {
	if r.wake == nil {
		return
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *Runtime) watch(ctx context.Context, done chan struct{}) {
	defer close(done)
	delay := 5 * time.Second
	if r.cfg.Shared != nil {
		delay = 2 * time.Second
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.wake:
			r.life.Lock()
			if ctx.Err() == nil {
				r.reconcile()
			}
			r.life.Unlock()
		case <-t.C:
			if r.life.TryLock() {
				if ctx.Err() == nil {
					r.reconcile()
					if s := r.active.Load(); s != nil && s.ws.Connected() {
						delay = 30 * time.Second
					} else {
						delay = min(delay*2, 30*time.Second)
					}
				}
				r.life.Unlock()
			}
			if r.cfg.Shared != nil {
				delay = 2 * time.Second
			}
			t.Reset(delay)
		}
	}
}

func (r *Runtime) retire() {
	if old := r.active.Swap(nil); old != nil {
		old.jobs.Stop()
		if old.client.hc.Transport != nil {
			old.client.hc.CloseIdleConnections()
		}
		if old.release != nil {
			old.release()
		}
		// Join a host stats update that passed the generation check before detach.
		old.mu.Lock()
		old.mu.Unlock()
	}
}

func (r *Runtime) Stop() {
	r.life.Lock()
	defer r.life.Unlock()
	if r.cancel == nil {
		return
	}
	r.cancel()
	r.retire()
	<-r.watched
	r.cancel = nil
}

// Change is the mutation barrier for login, logout, claims and gateway edits.
// Even A -> B -> A receives fresh sessions. No old task can use the new files.
func (r *Runtime) Change(change func() error) error {
	_, err := r.ChangeGeneration(change)
	return err
}

// ChangeGeneration pins any follow-up work (for example a post-claim pull)
// to the exact session created by change, even across same-node reclaims.
func (r *Runtime) ChangeGeneration(change func() error) (uint64, error) {
	r.life.Lock()
	defer r.life.Unlock()
	if r.cancel == nil || change == nil {
		return 0, ErrInactive
	}
	r.retire()
	err := change()
	r.reconcile()
	if s := r.active.Load(); s != nil && err == nil {
		return s.state.Generation, nil
	}
	return 0, err
}

func (cfg Config) resolve() (scope, error) {
	if cfg.Shared == nil {
		return resolve()
	}
	state, err := cfg.Shared()
	if err != nil {
		return scope{}, err
	}
	v, err := resolve()
	v.shared = state
	return v, err
}

func (r *Runtime) reconcile() {
	v, err := r.cfg.resolve()
	var id *nodeIdentity
	var idErr error
	if err == nil {
		id, idErr = loadNodeIdentity(v.dir, v.node)
	}
	old := r.active.Load()
	if err == nil && idErr == nil && old != nil && old.ctx.Err() == nil && old.scope.equal(v) &&
		old.id != nil && nodehttp.SameSigner(old.id.nodeID, old.id.signer.Shared(), id.nodeID, id.signer.Shared()) {
		return
	}
	r.retire()
	if err != nil || idErr != nil || r.next == ^uint64(0) {
		return
	}
	r.next++
	s := newSession(v, id, r.cfg, r.next, r.triggerReconcile)
	if !s.current() {
		s.jobs.Cancel()
		return
	}
	ws, err := s.socket()
	if err != nil {
		s.jobs.Cancel()
		return
	}
	s.ws = ws
	r.active.Store(s)
	s.jobs.Go(func(context.Context) { s.bundles() })
	if v.shared.Passive {
		return
	}
	s.jobs.Go(func(context.Context) {
		defer s.jobs.Cancel()
		if s.cfg.EnterControl != nil {
			release, err := s.cfg.EnterControl(s.ctx)
			if err != nil {
				return
			}
			s.release = release
			if !s.current() {
				return
			}
		}
		// VPN statistics may arrive before the host finishes handing over
		// control. Keep the signal queued until the lease has been acquired.
		s.jobs.Go(func(ctx context.Context) {
			s.client.relay.RunProbeSync(ctx, s.current, func(ctx context.Context, path string, body []byte) error {
				s.mu.Lock()
				req, cancel := context.WithCancel(ctx)
				s.cancelProbe = cancel
				s.mu.Unlock()
				defer cancel()
				code, _, _, err := s.client.doSigned(req, s.id, s.scope.gateways, "POST", path, body, body, nil)
				if err == nil && code != 200 {
					return fmt.Errorf("probe sync HTTP %d", code)
				}
				return err
			})
		})
		s.jobs.RunControl(ws, false, s.beat, s.heartbeat)
	})
}

type session struct {
	bundleError           string // guarded by mu, independent of heartbeat health
	release               func()
	scope                 scope
	cfg                   Config
	id                    *nodeIdentity
	ctx                   context.Context
	jobs                  *lifecycle.Session
	projection            bundle.Projection
	client                *nodeHTTPClient
	ws                    *transport.Client
	requests              chan request
	refresh, beat, report chan struct{}
	mu                    sync.RWMutex
	state                 Status
	lastRebind            time.Time
	cancelBeat            context.CancelFunc
	cancelProbe           context.CancelFunc
}

func newSession(v scope, id *nodeIdentity, cfg Config, generation uint64, onAuthReload func()) *session {
	jobs := lifecycle.NewSession(context.Background(), func() bool {
		resolved, err := cfg.resolve()
		return err == nil && resolved.equal(v)
	})
	hc := &http.Client{Timeout: 15 * time.Second}
	if base, ok := http.DefaultTransport.(*http.Transport); ok && cfg.Platform == "android" {
		hc.Transport = base.Clone()
	}
	return &session{scope: v, cfg: cfg, id: id, ctx: jobs.Context(), jobs: jobs,
		client:   &nodeHTTPClient{relay: nodehttp.Client{ProbeDir: v.dir}, current: jobs.Current, hc: hc, onAuthReload: onAuthReload},
		requests: make(chan request), refresh: make(chan struct{}, 1), beat: make(chan struct{}, 1), report: make(chan struct{}, 1),
		state: Status{Generation: generation, Account: v.account, Tenant: v.tenant, Node: v.node, Gateway: v.gateways[0]}}
}

func (s *session) current() bool { return s.jobs.Current() }

// Transport callbacks can outlive a connection. They only signal their own
// generation's bounded channels. No callback writes host state or starts work.
func (s *session) signal(ch chan struct{}) {
	if s.ctx.Err() != nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}
func (s *session) socket() (*transport.Client, error) {
	refresh := func() { s.signal(s.refresh) }
	control := lifecycle.Control{
		Session: s.jobs,
		Before:  func(context.Context) { s.signal(s.report) },
		Refresh: func(context.Context) { refresh() },
		After:   func(context.Context) { s.signal(s.beat) },
		Changed: refresh,
		Other:   func(name string, _ map[string]string) { s.client.relay.ProbeEvent(name) },
	}
	return control.Socket(s.scope.node, s.scope.gateways, transport.Handlers{
		OnCommand: func(_ context.Context, req commands.Request) commands.Result {
			return commands.Result{ID: req.ID, Error: "tunnel lifecycle belongs to the host"}
		},
	}, nil)
}

func (r *Runtime) Status() Status {
	s := r.active.Load()
	if s == nil || !s.current() {
		return Status{}
	}
	s.mu.RLock()
	st := s.state
	cfgErr := s.bundleError
	if cfgErr == "" {
		cfgErr = s.projection.LastError()
	}
	st.ConfigError = cfgErr
	if cfgErr != "" {
		st.LastError = cfgErr
	}
	s.mu.RUnlock()
	ws := s.ws.Status()
	st.Connected = ws.Connected
	if !ws.Connected {
		st.GatewayError = ws.LastError
		if st.LastError == "" {
			st.LastError = ws.LastError
		}
	}
	if r.active.Load() != s {
		return Status{}
	}
	return st
}

// NetworkRebound refreshes the network epoch through the normal authenticated
// heartbeat worker. It never changes the VPN state or extends a local grant.
func (r *Runtime) NetworkRebound(generation uint64) {
	s := r.active.Load()
	if s == nil || !s.current() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.active.Load() != s || generation != s.state.Generation || !s.state.VPN.Running || time.Since(s.lastRebind) < 5*time.Second {
		return
	}
	s.lastRebind = time.Now()
	// A stale pooled POST can occupy the full heartbeat deadline on LTE.
	// Cancel only the two read/sync operations, never a config mutation.
	if s.cfg.Platform == "android" {
		if s.cancelBeat != nil {
			s.cancelBeat()
		}
		if s.cancelProbe != nil {
			s.cancelProbe()
		}
		if s.client.hc.Transport != nil {
			s.client.hc.CloseIdleConnections()
		}
		if s.ws != nil {
			s.ws.NetworkRebound()
		}
	}
	s.client.relay.NetworkRebound()
	s.signal(s.beat)
}

func (r *Runtime) UpdateVPN(generation uint64, st VPNStats) {
	s := r.active.Load()
	if s == nil || generation != s.state.Generation || !s.current() {
		return
	}
	s.mu.Lock()
	if s.ctx.Err() != nil || r.active.Load() != s {
		s.mu.Unlock()
		return
	}
	old := s.state.VPN
	if st.Running {
		st.StartedAt = old.StartedAt
		if !old.Running {
			st.StartedAt = time.Now().Unix()
		}
	} else {
		st.StartedAt = 0
	}
	s.state.VPN = st
	s.mu.Unlock()
	if old.Running != st.Running {
		s.signal(s.beat)
	}
}

func (s *session) heartbeat(parent context.Context) {
	s.mu.Lock()
	st, epoch := s.state.VPN, s.lastRebind
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	s.cancelBeat = cancel
	s.mu.Unlock()
	obs, err := s.client.sendHeartbeat(ctx, s.id, s.scope.gateways, st, s.cfg.Interface)
	cancel()
	if !s.current() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastRebind != epoch {
		return
	}
	s.state.HeartbeatOK = err == nil
	if err != nil {
		s.state.LastError = fmt.Sprintf("heartbeat: %v", err)
	} else {
		s.state.LastHeartbeatAt = time.Now().Unix()
		s.state.LastError = ""
		s.state.ObservedIP = utils.PublicObservation(obs)
	}
}

// WithSession joins a host operation to the session visible at entry. Do not
// call lifecycle methods from fn: retirement waits for all admitted work.
func (r *Runtime) WithSession(fn func(context.Context) error) error {
	s := r.active.Load()
	if s == nil || fn == nil || !r.life.TryLock() {
		return ErrInactive
	}
	if r.active.Load() != s || s.scope.shared.Passive || !s.current() {
		r.life.Unlock()
		return ErrInactive
	}
	var err error
	if !s.jobs.Do(func(ctx context.Context) {
		// Admit while still holding life, then let retirement cancel and join fn.
		r.life.Unlock()
		err = fn(ctx)
	}) {
		r.life.Unlock()
		return ErrInactive
	}
	if r.active.Load() != s || !s.current() {
		return ErrInactive
	}
	return err
}
