//go:build mynet_xfer && cgo

package localapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

type xferMap = map[string]any
type xferScope struct{ User, Tenant, Profile, Node string }
type xferIdentity struct {
	StorageID string `json:"storage_id,omitempty"`
	Node      string `json:"node_id"`
	VIP       string `json:"listen_addr"`
	Port      int    `json:"listen_port"`
	Cert      string `json:"cert_sha256"`
}
type xferService struct {
	offerPending *albumOffer
	companion    *desktopTransferClient
	photoTargets map[string]photoDestination
	mu           sync.Mutex
	native       xferNative
	scope        xferScope
	identity     xferIdentity
	root         string
	stop         chan struct{}
	closed       bool
	failures     map[string]string
}

var xferID = regexp.MustCompile("^xfer_[0-9a-f]{16}$")
var xferUpload = regexp.MustCompile("^[0-9a-f]{64}$")
var errXferScope = errors.New("请先登录并连接本机组网")
var errXferInput = errors.New("文件或任务参数无效")
var errXferTicket = errors.New("申请已失效，或票据与当前设备不匹配")

func (s *Server) registerXfer() { s.mux.HandleFunc("/api/v1/xfer/", s.handleXfer) }
func (x *xferService) reset() {
	if x.stop != nil {
		close(x.stop)
		x.stop = nil
	}
	x.native.close()
	x.identity = xferIdentity{}
	x.scope = xferScope{}
	x.root = ""
	x.failures = nil
	x.photoTargets = nil
	x.offerPending = nil
}
func (x *xferService) close() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.closed = true
	x.reset()
}
func (s *Server) transferScope() (xferScope, *mcpCredential) {
	if client := s.xfer.companion; client != nil {
		return client.scope()
	}
	return currentXferScope()
}

func currentXferScope() (xferScope, *mcpCredential) {
	c := readMCPCredential().Cred
	raw, err := os.ReadFile(filepath.Join(mcpHomeDir(), "conf", "mode.json"))
	if os.IsNotExist(err) {
		raw, err = os.ReadFile(filepath.Join(mcpHomeDir(), "mode.json"))
	}
	if c == nil || c.UserID == "" || c.Token == "" || err != nil {
		return xferScope{}, nil
	}
	m, err := domain.DecodeModeFile(raw)
	if err != nil || m == nil || m.Active.NodeID == "" {
		return xferScope{}, nil
	}
	return xferScope{c.UserID, c.TenantID, m.Active.TenantID, m.Active.NodeID}, c
}

func (s *Server) xferCloud(ctx context.Context, c *mcpCredential, path string, target any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	data, status, err := s.mcpCloudCall(ctx, c, "GET", "/api/v1/social/xfer/"+path, nil)
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err != nil || status != 200 || json.Unmarshal(data, &envelope) != nil || json.Unmarshal(envelope.Data, target) != nil {
		return errors.New("无法读取快传授权，请检查登录和网络")
	}
	return nil
}

func privateXferDir(path string) bool {
	if os.MkdirAll(path, 0700) != nil {
		return false
	}
	for i := 0; i < 3; i++ {
		st, err := os.Lstat(path)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 && runtime.GOOS != "windows" {
			return false
		}
		path = filepath.Dir(path)
	}
	return true
}

func (s *Server) xferStart(ctx context.Context, scope xferScope, c *mcpCredential) error {
	x := &s.xfer
	st, err := s.opsJSON([]string{"node-status", "--json"})
	vip := strings.Split(fmt.Sprint(st["overlay_ip"]), "/")[0]
	if err != nil || st["config_mismatch"] == true || fmt.Sprint(st["node_id"]) != scope.Node {
		return errXferScope
	}
	if runtime.GOOS == "android" || runtime.GOOS == "ios" {
		// Desktop process detection cannot see VpnService or PacketTunnel.
		// Resolve this exact account's node, then require a real local UDP bind.
		vip, err = s.photoNodeIP(ctx, c, scope.Node)
		if err != nil {
			return err
		}
		probe, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(vip)})
		if e != nil {
			return errXferScope
		}
		probe.Close()
	} else if st["state"] != "RUNNING" && st["state"] != "DEGRADED" {
		return errXferScope
	}
	ip := net.ParseIP(vip)
	if ip.To4() == nil || !ip.IsPrivate() {
		return errXferScope
	}
	if x.identity.VIP == vip && x.scope == scope {
		return nil
	}
	x.reset()
	var key struct {
		Key string `json:"verifying_key_hex"`
	}
	if err = s.xferCloud(ctx, c, "public-key", &key); err != nil {
		return err
	}
	if raw, e := hex.DecodeString(key.Key); e != nil || len(raw) != 32 {
		return errXferTicket
	}
	if now, _ := s.transferScope(); now != scope {
		return errXferScope
	}
	data, _ := json.Marshal(scope)
	home := mcpHomeDir()
	if x.companion != nil {
		home = x.companion.home
	}
	root := filepath.Join(home, "var", "xfer", fmt.Sprintf("%x", sha256.Sum256(data)))
	for _, dir := range []string{"engine", "out", "in", "queue"} {
		if !privateXferDir(filepath.Join(root, dir)) {
			return errors.New("无法创建快传私有目录")
		}
	}
	cfg := xferMap{"bind_vip": vip, "bind_port": 19527, "data_dir": filepath.Join(root, "engine"), "api_verifying_key_hex": key.Key, "max_parallel_streams": 4, "rate_limit_bytes_per_sec": 0}
	if err = x.native.call(xferMap{"op": "start", "config": cfg}, &x.identity); err != nil {
		x.reset()
		return err
	}
	x.identity.Node = scope.Node
	x.identity.StorageID = filepath.Base(root)
	x.identity.VIP = vip
	x.scope = scope
	x.root = root
	x.failures = make(map[string]string)
	x.stop = make(chan struct{})
	x.pruneStaging(time.Now())
	go s.watchScope(x.stop)
	go s.watchTransfers(x.stop)
	return nil
}

// Stop the listener even if all GUI windows were closed before logout.
func (s *Server) watchScope(stop chan struct{}) {
	x := &s.xfer
	lastCleanup := time.Now()
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			now, _ := s.transferScope()
			x.mu.Lock()
			if x.stop == stop && time.Since(lastCleanup) > time.Hour {
				x.pruneStaging(time.Now())
				lastCleanup = time.Now()
			}
			if x.stop == stop && now != x.scope {
				x.reset()
			}
			x.mu.Unlock()
		}
	}
}

func (s *Server) watchTransfers(stop chan struct{}) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.advanceXfer(stop)
		}
	}
}

func (s *Server) handleXfer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	op := strings.TrimPrefix(r.URL.Path, "/api/v1/xfer/")
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if op == "open" && r.Method == "GET" && net.ParseIP(host).IsLoopback() && r.Header.Get("Origin") == "" && r.Header.Get("Sec-Fetch-Site") != "cross-site" {
		http.Redirect(w, r, "/api/v1/xfer/panel", http.StatusSeeOther)
		return
	}
	cookie, e := r.Cookie(AuthCookieName)
	origin := r.Header.Get("Origin")
	if !net.ParseIP(host).IsLoopback() || e != nil || cookie.Value == "" || cookie.Value != s.Token() ||
		(origin != "" && origin != "http://"+r.Host) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		http.Error(w, "forbidden", 403)
		return
	}
	if op == "panel" && r.Method == "GET" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		w.Write(xferPanel)
		return
	}
	if op == "capabilities" && r.Method == "GET" {
		writeJSON(w, 200, xferMap{"data": xferMap{"protocol": 1, "photo_backup": 1}})
		return
	}
	download := op == "download" && r.Method == "GET"
	if !download && (r.Method != "POST" || r.Header.Get("X-MyNet-Xfer") != "1") {
		http.Error(w, "invalid request", 405)
		return
	}
	x := &s.xfer
	x.mu.Lock()
	scope, c := s.transferScope()
	if x.scope != scope {
		x.reset()
	}
	if c == nil || x.closed {
		x.mu.Unlock()
		writeJSON(w, 401, xferMap{"message": errXferScope.Error()})
		return
	}
	if download {
		f, name := x.download(r.URL.Query().Get("id"), r.URL.Query().Get("name"))
		x.mu.Unlock()
		if f == nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
		http.ServeContent(w, r, name, time.Time{}, f)
		return
	}
	defer x.mu.Unlock()
	var result any
	var err error
	switch {
	case op == "identity":
		err = s.xferStart(r.Context(), scope, c)
		result = x.identity
	case x.root == "":
		err = errXferScope
	case op == "upload":
		result, err = x.upload(w, r)
	default:
		var req xferRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			err = errXferInput
		} else {
			result, err = s.xferCommand(r.Context(), c, op, req)
		}
	}
	if err != nil {
		writeJSON(w, 400, xferMap{"message": err.Error()})
		return
	}
	writeJSON(w, 200, xferMap{"success": true, "data": result})
}

type xferRequest struct {
	Node  string   `json:"node,omitempty"`
	Cert  string   `json:"cert,omitempty"`
	ID    string   `json:"id"`
	Files []string `json:"files"`
	Rate  uint64   `json:"rate"`
}
type xferFile struct {
	Rel string `json:"rel_path"`
	Abs string `json:"abs_path"`
}

func (x *xferService) upload(w http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	name, id := q.Get("name"), q.Get("id")
	off, e := strconv.ParseInt(q.Get("offset"), 10, 64)
	if e != nil || off < 0 || off > 100<<30 || !filepath.IsLocal(name) || strings.ContainsAny(name, "/\\:\x00") || name == "." || len(name) > 255 {
		return nil, errXferInput
	}
	if id == "" && off == 0 {
		id = newToken()
		if os.Mkdir(filepath.Join(x.root, "out", id), 0700) != nil {
			return nil, errXferInput
		}
	}
	if !xferUpload.MatchString(id) {
		return nil, errXferInput
	}
	path := filepath.Join(x.root, "out", id, name)
	var available uint64
	if err := x.native.call(xferMap{"op": "space"}, &available); err != nil || available < 4<<20 {
		return nil, errors.New("暂存空间不足，需保留 2 GiB 可用空间")
	}
	if info, err := os.Lstat(filepath.Dir(path)); err != nil || !info.IsDir() {
		return nil, errXferInput
	}
	if off > 0 {
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
			return nil, errXferInput
		}
	}
	flags := os.O_WRONLY | os.O_APPEND
	if off == 0 {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, errXferInput
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != off {
		return nil, errXferInput
	}
	n, err := io.Copy(f, http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		_ = f.Truncate(off)
		return nil, errors.New("暂存失败，请检查磁盘空间")
	}
	return xferMap{"id": id, "offset": off + n}, nil
}

func (x *xferService) files(ids []string) ([]xferFile, error) {
	if len(ids) < 1 || len(ids) > 10000 {
		return nil, errXferInput
	}
	out := make([]xferFile, 0, len(ids))
	for _, id := range ids {
		if !xferUpload.MatchString(id) {
			return nil, errXferInput
		}
		dir := filepath.Join(x.root, "out", id)
		if st, e := os.Lstat(dir); e != nil || !st.IsDir() {
			return nil, errXferInput
		}
		items, e := os.ReadDir(dir)
		if e != nil || len(items) != 1 || !items[0].Type().IsRegular() {
			return nil, errXferInput
		}
		name := items[0].Name()
		out = append(out, xferFile{name, filepath.Join(dir, name)})
	}
	return out, nil
}

type xferRecord struct {
	SenderNode string `json:"sender_node_id"`
	Status     string `json:"status"`
	Sender     string `json:"sender_user_id"`
	Receiver   string `json:"receiver_user_id"`
	Ticket     struct {
		Payload   string `json:"payload_json"`
		Signature string `json:"sig_ed25519_b64"`
	} `json:"ticket"`
}

func (s *Server) xferCommand(ctx context.Context, c *mcpCredential, op string, req xferRequest) (any, error) {
	x := &s.xfer
	args := xferMap{"op": op, "id": req.ID}
	switch op {
	case "inbox", "friend-send", "friend-approve":
		return s.friendControl(ctx, c, op, req)
	case "photo-recent", "photo-pair", "photo-revoke", "photo-send", "photo-status", "photo-check", "photo-repair", "photo-cancel", "photo-offer", "photo-confirm", "photo-select":
		return s.photoCommand(ctx, c, op, req)
	case "tasks":
		return x.tasks()
	case "manifest", "queue":
		files, err := x.files(req.Files)
		if err != nil {
			return nil, err
		}
		if op == "queue" {
			if !xferID.MatchString(req.ID) {
				return nil, errXferInput
			}
			var rec xferRecord
			if err := s.xferCloud(ctx, c, "requests/"+req.ID, &rec); err != nil {
				return nil, err
			}
			if now, _ := s.transferScope(); now != x.scope {
				return nil, errXferScope
			}
			if rec.Sender != x.scope.User || rec.SenderNode != x.scope.Node || (rec.Status != "pending" && rec.Status != "approved" && rec.Status != "ready") {
				return nil, errXferTicket
			}
			return nil, x.remember(req)
		}
		args["files"] = files
	case "rate":
		args["rate"] = req.Rate
	case "pause", "resume", "cancel", "accept":
		if !xferID.MatchString(req.ID) {
			return nil, errXferInput
		}
	default:
		return nil, errXferInput
	}
	if op == "accept" {
		var rec xferRecord
		if err := s.xferCloud(ctx, c, "requests/"+req.ID, &rec); err != nil {
			return nil, err
		}
		if now, _ := s.transferScope(); now != x.scope {
			return nil, errXferScope
		}
		if err := x.authorize(args, req.ID, rec); err != nil {
			return nil, err
		}
		if err := x.remember(xferRequest{ID: req.ID}); err != nil {
			return nil, err
		}
	}
	if op == "cancel" {
		x.forget(req.ID)
	}
	var result any
	if err := x.native.call(args, &result); err != nil {
		if op == "accept" {
			x.forget(req.ID)
		}
		return nil, err
	}
	return result, nil
}

// The browser can identify a request but cannot supply a key, ticket, VIP or path.
// The engine verifies the original bytes and Ed25519 signature before authorizing I/O.
func (x *xferService) authorize(args xferMap, id string, rec xferRecord) error {
	var t struct {
		ID           string `json:"ticket_id"`
		Sender       string `json:"sender_node_id"`
		Receiver     string `json:"receiver_node_id"`
		SenderCert   string `json:"sender_cert_sha256"`
		ReceiverCert string `json:"receiver_cert_sha256"`
		VIP          string `json:"receiver_vip"`
		Port         int    `json:"receiver_port"`
	}
	if !xferID.MatchString(id) || json.Unmarshal([]byte(rec.Ticket.Payload), &t) != nil || t.ID != id || !net.ParseIP(t.VIP).IsPrivate() || t.Sender == t.Receiver {
		return errXferTicket
	}
	local := x.identity
	if args["op"] == "send" {
		if rec.Status != "ready" || rec.Sender != x.scope.User || t.Sender != local.Node || t.SenderCert != local.Cert {
			return errXferTicket
		}
	} else {
		if (rec.Status != "approved" && rec.Status != "ready") || rec.Receiver != x.scope.User || t.Receiver != local.Node || t.ReceiverCert != local.Cert || t.VIP != local.VIP || t.Port != local.Port {
			return errXferTicket
		}
		args["dir"] = filepath.Join(x.root, "in", id)
	}
	args["payload"] = rec.Ticket.Payload
	args["signature"] = rec.Ticket.Signature
	return nil
}

func (x *xferService) tasks() ([]xferMap, error) {
	var rows []xferMap
	if err := x.native.call(xferMap{"op": "tasks"}, &rows); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, row := range rows {
		delete(row, "save_dir")
		if row["error"] != nil {
			row["error"] = "文件传输未完成，请检查连接或可用空间"
		}
		id, _ := row["session_id"].(string)
		if !xferID.MatchString(id) {
			continue
		}
		seen[id] = true
		if row["direction"] == "receive" && row["state"] == "completed" {
			row["downloads"], _ = x.received(id)
		}
	}
	for id, op := range x.failures {
		if !seen[id] {
			direction := "send"
			if op == "accept" {
				direction = "receive"
			}
			rows = append(rows, xferMap{"session_id": id, "state": "failed", "direction": direction, "error": "快传启动失败，请重新发起", "total_files": 0, "committed_files": 0, "total_bytes": 0, "transferred_bytes": 0, "bytes_per_sec": 0})
		}
	}
	// Committed files survive a daemon restart. Partial data is in .mntp_tmp.
	dirs, _ := os.ReadDir(filepath.Join(x.root, "in"))
	for _, d := range dirs {
		id := d.Name()
		if !d.IsDir() || seen[id] || !xferID.MatchString(id) {
			continue
		}
		names, size := x.received(id)
		if len(names) > 0 {
			rows = append(rows, xferMap{"session_id": id, "direction": "receive", "state": "completed", "total_files": len(names), "committed_files": len(names), "transferred_bytes": size, "total_bytes": size, "bytes_per_sec": 0, "downloads": names})
		}
	}
	return rows, nil
}

func (x *xferService) received(id string) ([]string, int64) {
	var names []string
	var size int64
	root := filepath.Join(x.root, "in", id)
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Name() == ".mntp_tmp" && d.IsDir() {
			return filepath.SkipDir
		}
		if d.Type().IsRegular() {
			if info, e := d.Info(); e == nil {
				rel, _ := filepath.Rel(root, path)
				names = append(names, filepath.ToSlash(rel))
				size += info.Size()
			}
		}
		return nil
	})
	return names, size
}

func (x *xferService) download(id, name string) (*os.File, string) {
	if x.root == "" || !xferID.MatchString(id) || !filepath.IsLocal(name) || strings.ContainsAny(name, "\\:") {
		return nil, ""
	}
	root := filepath.Join(x.root, "in", id)
	if st, e := os.Lstat(root); e != nil || !st.IsDir() {
		return nil, ""
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." || part == ".mntp_tmp" {
			return nil, ""
		}
		root = filepath.Join(root, part)
		st, e := os.Lstat(root)
		if e != nil || st.Mode()&os.ModeSymlink != 0 {
			return nil, ""
		}
	}
	f, e := os.Open(root)
	if e != nil {
		return nil, ""
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, ""
	}
	return f, filepath.Base(name)
}
