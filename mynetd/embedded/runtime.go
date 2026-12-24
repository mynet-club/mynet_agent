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

	"github.com/mynet-club/mynet_agent/mynetd/commands"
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
	BundleRevision                 int64
	VPN                            VPNStats
}

type scope struct {
	shared                                  SharedState
	home, cache, account, tenant, node, dir string
	gateways                                []string
}

func resolve() (scope, error) {
	var v scope
	v.home = os.Getenv("MYNET_HOME")
	if !filepath.IsAbs(v.home) {
		return v, ErrInactive
	}
	v.cache = utils.VarDirPath()
	raw, err := os.ReadFile(filepath.Join(v.home, "conf", "mode.json"))
	if err != nil {
		return v, ErrInactive
	}
	m, err := domain.DecodeModeFile(raw)
	if err != nil || m.Mode != domain.ModeOnline {
		return v, ErrInactive
	}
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
	r.reconcile()
	go r.watch(ctx, r.watched)
	return nil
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
		old.cancel()
		old.jobs.Wait()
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
	old := r.active.Load()
	if err == nil && old != nil && old.ctx.Err() == nil && old.scope.equal(v) {
		return
	}
	r.retire()
	if err != nil || r.next == ^uint64(0) {
		return
	}
	id, err := loadNodeIdentity(v.dir, v.node)
	if err != nil {
		return
	}
	r.next++
	s := newSession(v, id, r.cfg, r.next)
	if !s.current() {
		s.cancel()
		return
	}
	ws, err := s.socket()
	if err != nil {
		s.cancel()
		return
	}
	s.ws = ws
	if v.shared.Passive {
		s.jobs.Add(1)
		r.active.Store(s)
		go func() { defer s.jobs.Done(); s.bundles() }()
		return
	}
	s.jobs.Add(2)
	r.active.Store(s)
	go func() {
		defer s.jobs.Done()
		defer s.cancel()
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
		s.jobs.Add(1)
		go func() { defer s.jobs.Done(); s.heartbeats() }()
		_ = ws.Run(s.ctx)
	}()
	go func() { defer s.jobs.Done(); s.bundles() }()
}

type session struct {
	release               func()
	scope                 scope
	cfg                   Config
	id                    *nodeIdentity
	ctx                   context.Context
	cancel                context.CancelFunc
	jobs                  sync.WaitGroup
	client                *nodeHTTPClient
	ws                    *transport.Client
	requests              chan request
	refresh, beat, report chan struct{}
	mu                    sync.RWMutex
	state                 Status
}

func newSession(v scope, id *nodeIdentity, cfg Config, generation uint64) *session {
	ctx, cancel := context.WithCancel(context.Background())
	return &session{scope: v, cfg: cfg, id: id, ctx: ctx, cancel: cancel,
		client:   &nodeHTTPClient{hc: &http.Client{Timeout: 15 * time.Second}},
		requests: make(chan request), refresh: make(chan struct{}, 1), beat: make(chan struct{}, 1), report: make(chan struct{}, 1),
		state: Status{Generation: generation, Account: v.account, Tenant: v.tenant, Node: v.node, Gateway: v.gateways[0]}}
}

func (s *session) current() bool {
	if s.ctx.Err() != nil {
		return false
	}
	v, err := s.cfg.resolve()
	if err != nil || !v.equal(s.scope) {
		s.cancel()
		return false
	}
	return s.ctx.Err() == nil
}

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
	cfg := transport.DefaultConfig()
	cfg.NodeID, cfg.Gateways = s.scope.node, s.scope.gateways
	return transport.New(cfg, transport.Handlers{
		OnConnect: func(ctx context.Context) {
			if ctx.Err() == nil {
				s.signal(s.report)
				s.signal(s.refresh)
				s.signal(s.beat)
			}
		},
		OnEvent: func(name string, _ map[string]string) {
			if name == "bundle_changed" || name == "config_changed" {
				s.signal(s.refresh)
			}
		},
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
	s.mu.RUnlock()
	ws := s.ws.Status()
	st.Connected = ws.Connected
	if !ws.Connected && st.LastError == "" {
		st.LastError = ws.LastError
	}
	if r.active.Load() != s {
		return Status{}
	}
	return st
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

func (s *session) heartbeats() {
	timer := time.NewTicker(30 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.beat:
		case <-timer.C:
		}
		if !s.current() {
			return
		}
		s.mu.RLock()
		st, wan := s.state.VPN, s.state.ObservedIP
		s.mu.RUnlock()
		ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		obs, err := s.client.sendHeartbeat(ctx, s.id, s.scope.gateways, st, wan, s.cfg.Interface)
		cancel()
		if !s.current() {
			return
		}
		s.mu.Lock()
		s.state.HeartbeatOK = err == nil
		if err != nil {
			s.state.LastError = fmt.Sprintf("heartbeat: %v", err)
		} else {
			s.state.LastHeartbeatAt = time.Now().Unix()
			s.state.LastError = ""
			if obs != "" {
				s.state.ObservedIP = obs
			}
		}
		s.mu.Unlock()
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
	s.jobs.Add(1)
	r.life.Unlock()
	defer s.jobs.Done()
	err := fn(s.ctx)
	if r.active.Load() != s || !s.current() {
		return ErrInactive
	}
	return err
}
