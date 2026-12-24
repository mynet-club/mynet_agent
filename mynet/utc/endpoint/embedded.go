//go:build linux || darwin

package endpoint

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// EmbeddedSync belongs to one host lifecycle. The host serializes Prepare,
// Tick and disposal with native start/stop. No background writer survives stop.
type EmbeddedSync struct {
	mu             sync.Mutex
	writer         *os.File
	opts           ReconcileOptions
	state          *ReconcileState
	boot           string
	dir            string
	peer           uint64
	bind           ExportEndpoint
	started        uint64
	pendingSince   time.Time
	historyChecked bool
	Stage          int // host diagnostic, read only by serialized lifecycle owner
	configSum      [32]byte
}

var ErrEmbeddedUnavailable = errors.New("embedded UTC projection unavailable")

// EmbeddedStateDir keeps the AF_UNIX path below 108 bytes even with a
// 20-digit pair ID. Bind state to both tenant and canonical node directory.
func EmbeddedStateDir(dir, tenant string) string {
	key := sha256.Sum256([]byte(tenant + "\x00" + dir))
	return filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(dir))), "u", hex.EncodeToString(key[:10]))
}

// PrepareEmbedded runs before the sole embedded utcd starts. Only transient
// bridge reports are retired. Lease, trust and GNB recovery records survive.
func PrepareEmbedded(dir, tenant, boot string) (*EmbeddedSync, error) {
	conf := filepath.Join(dir, "utc", "utcd.conf")
	summary, err := ParseConfig(conf)
	state := EmbeddedStateDir(dir, tenant)
	home := filepath.Dir(filepath.Dir(filepath.Dir(dir)))
	if home != utils.GetMyNetHome() || err != nil || tenant == "" || !isCanonicalBootIDHex(boot) || !filepath.IsAbs(dir) || summary.StateDir != state || len(summary.Peers) != 1 || !EmbeddedEnabled(home, conf) {
		return nil, ErrEmbeddedUnavailable
	}
	raw, err := os.ReadFile(conf)
	if err != nil {
		return nil, err
	}
	peer := summary.Peers[0]
	bind, ok := parseExportEndpointFromHostPort(peer.UDPBind)
	if !ok || !bind.IP.IsLoopback() || peer.TransportID == 0 {
		return nil, ErrEmbeddedUnavailable
	}
	if err = EnsureEmbeddedDir(home, state); err != nil {
		return nil, err
	}
	// Serialize even two hosts racing before GNB has taken its managed lock.
	writer, err := os.OpenFile(filepath.Join(dir, "utc", "sync.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	acquired := false
	defer func() {
		if !acquired {
			writer.Close()
		}
	}()
	if err = syscall.Flock(int(writer.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	pairs := filepath.Join(state, "pairs")
	if fi, e := os.Lstat(pairs); e == nil && !fi.IsDir() {
		return nil, ErrEmbeddedUnavailable
	}
	entries, err := os.ReadDir(pairs)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, ErrEmbeddedUnavailable
		}
		if entry.IsDir() {
			if err = os.Remove(filepath.Join(pairs, entry.Name(), "bridge.status")); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
		}
	}
	opts := ReconcileOptions{StateDir: state, UTCConfPath: filepath.Join(dir, "utc.conf"), UTCDConfPath: conf, MyNetHome: home, ProcessAliveFn: func(pid int) bool { return pid == os.Getpid() }, RequireExport: true}
	acquired = true
	return &EmbeddedSync{writer: writer, opts: opts, configSum: sha256.Sum256(raw), state: NewReconcileState(), boot: boot, dir: dir, peer: peer.TransportID, bind: bind, started: uint64(time.Now().Unix())}, nil
}

// Stop joins an in-flight Tick and invalidates all subsequent calls.
func (s *EmbeddedSync) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writer != nil {
		s.writer.Close()
		s.writer = nil
	}
}

// Tick returns ready only after GNB acknowledges the same boot, configuration
// and export. Pending is safe only while workers have not yet started, or
// during a renewal while the old export is still enforced by GNB.
func (s *EmbeddedSync) Tick(running bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writer == nil {
		return false, ErrEmbeddedUnavailable
	}
	s.Stage = 1
	o := s.opts
	config, readErr := os.ReadFile(o.UTCDConfPath)
	if !running || readErr != nil || sha256.Sum256(config) != s.configSum || !EmbeddedEnabled(o.MyNetHome, o.UTCDConfPath) {
		return false, ErrEmbeddedUnavailable
	}
	s.Stage = 2
	st, ok := loadGNBStatusIdentity(s.dir)
	if !ok || st.BootID != s.boot || st.ProcessID != uint64(os.Getpid()) {
		return false, ErrEmbeddedUnavailable
	}
	o.NowUnix = uint64(time.Now().Unix())
	s.Stage = 3
	leases, err := LoadInstalledPairLeases(o.StateDir)
	if err != nil || len(leases) != 1 {
		return false, ErrEmbeddedUnavailable
	}
	s.Stage = 4
	bridges, err := loadBridgeStatusesWithAlive(o.StateDir, o.ProcessAliveFn)
	if err != nil {
		return false, err
	}
	var lease InstalledPairLease
	for _, lease = range leases {
	}
	b := bridges[lease.PairID]
	if lease.PairID == 0 || lease.PairGen == 0 || b.UpdatedAt > o.NowUnix || !b.Alive || !b.BridgeUp || b.UpdatedAt < s.started || b.PairGen != lease.PairGen || b.ExpiresAt <= o.NowUnix || lease.ExpiresAt <= o.NowUnix || !isCanonicalSHA256Hex(lease.Manifest) ||
		!((lease.SourceID == st.LocalID && lease.PeerID == s.peer) || (lease.PeerID == st.LocalID && lease.SourceID == s.peer)) {
		return false, ErrEmbeddedUnavailable
	}
	s.Stage = 5
	if st.Reason == "NEVER_ENABLED" {
		if st.ConfigGen != 0 {
			return false, ErrEmbeddedUnavailable
		}
	} else {
		id, alive := LoadGNBIdentity(o.UTCConfPath, o.ProcessAliveFn)
		if !alive || id.BootID != s.boot || id.LocalID != st.LocalID || id.ProcessID != st.ProcessID {
			return false, ErrEmbeddedUnavailable
		}
	}
	s.Stage = 6
	if !s.historyChecked {
		d := driver.GNBDriver{ConfDir: s.dir}
		required, e := d.EmbeddedUTCRequired()
		if e != nil || (required && st.Reason == "NEVER_ENABLED") {
			return false, ErrEmbeddedUnavailable
		}
		if e = d.MarkUTCManaged(); e != nil {
			return false, e
		}
		s.historyChecked = true
	}
	s.Stage = 7
	if _, err = BootstrapUTCConfIfMissing(o); err != nil {
		return false, err
	}
	s.Stage = 8
	_, gen, err := ReconcileUTCConf(o, s.state)
	if err != nil || gen == 0 {
		return false, ErrEmbeddedUnavailable
	}
	s.Stage = 9
	raw, err := os.ReadFile(o.UTCConfPath)
	f := strings.Fields(string(raw))
	num := func(v uint64) string { return strconv.FormatUint(v, 10) }
	if err != nil || len(f) != 21 {
		return false, ErrEmbeddedUnavailable
	}
	leaseEpoch, e1 := strconv.ParseUint(f[13], 10, 64)
	placementEpoch, e2 := strconv.ParseUint(f[14], 10, 64)
	pairGen, e3 := strconv.ParseUint(f[11], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || leaseEpoch == 0 || placementEpoch == 0 || pairGen < lease.PairGen ||
		f[0] != "utc-v2" || f[3] != num(st.LocalID) || f[4] != num(gen) || f[5] != s.boot || f[6] != num(st.ProcessID) ||
		f[8] != "peer" || f[9] != num(s.peer) || f[10] != num(lease.PairID) || f[12] != "2" ||
		f[15] != num(lease.ExpiresAt) || f[16] != num(uint64(s.bind.Family)) || f[17] != s.bind.FormatHex(true) ||
		f[18] != num(uint64(s.bind.Port)) || f[19] != "0" || f[20] != lease.Manifest {
		return false, ErrEmbeddedUnavailable
	}
	s.Stage = 10
	if st.ConfigGen != gen {
		if s.pendingSince.IsZero() {
			s.pendingSince = time.Now()
		}
		if st.ConfigGen > gen || time.Since(s.pendingSince) > 5*time.Second {
			return false, ErrEmbeddedUnavailable
		}
		return false, nil
	}
	s.Stage = 11
	s.pendingSince = time.Time{}
	status, err := os.ReadFile(filepath.Join(s.dir, "utc.status"))
	// status-v1 records the internal export mode and IPv4 layout, not the
	// utc-v2 wire representation. Require both the policy and its applied row.
	key := strings.Join(f[9:12], " ")
	policy := "\npolicy " + key + " 1 " + f[15] + " " + f[16] + " " + s.bind.FormatHex(false) + " " + f[18] + " 0 " + lease.Manifest + "\n"
	ack := "\npeer " + key + " APPLIED POLICY_LOADED " + lease.Manifest + " "
	if err != nil || st.Reason != "APPLIED" || st.Scope != f[1] || st.Instance != f[2] ||
		!strings.Contains(string(status), policy) || !strings.Contains(string(status), ack) {
		return false, ErrEmbeddedUnavailable
	}
	s.Stage = 12
	return true, nil
}

// EmbeddedEnabled preserves the desktop default and adds a per-node pause.
// An unreadable pause marker never authorizes a connection.
func EmbeddedEnabled(home, conf string) bool {
	_, err := os.Lstat(filepath.Join(filepath.Dir(conf), "paused"))
	return os.IsNotExist(err) && LoadUserUTCEnabled(home, conf)
}

// EnsureEmbeddedDir checks each component beneath the framework-owned app
// home. Android may disallow lstat of ancestors outside the sandbox.
func EnsureEmbeddedDir(home, dir string) error {
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || filepath.Clean(dir) != dir || !strings.HasPrefix(dir, home+string(os.PathSeparator)) {
		return ErrEmbeddedUnavailable
	}
	cur := home
	for _, part := range strings.Split(strings.TrimPrefix(dir, home+string(os.PathSeparator)), string(os.PathSeparator)) {
		cur = filepath.Join(cur, part)
		if err := os.Mkdir(cur, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		info, err := os.Lstat(cur)
		if err != nil || !info.IsDir() {
			return ErrEmbeddedUnavailable
		}
	}
	return nil
}
