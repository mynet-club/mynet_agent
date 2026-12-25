//go:build mynet_xfer && cgo

package localapi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

func testXfer(t *testing.T, key string) *xferService {
	t.Helper()
	x := &xferService{root: t.TempDir()}
	t.Cleanup(x.close)
	for _, d := range []string{"in", "out", "queue"} {
		if err := os.Mkdir(filepath.Join(x.root, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := xferMap{"bind_vip": "127.0.0.1", "bind_port": 0, "data_dir": filepath.Join(x.root, "engine"), "api_verifying_key_hex": key, "max_parallel_streams": 4, "rate_limit_bytes_per_sec": 0}
	if err := x.native.call(xferMap{"op": "start", "config": cfg}, &x.identity); err != nil {
		t.Fatal(err)
	}
	return x
}

func TestXferRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, b := testXfer(t, hex.EncodeToString(pub)), testXfer(t, hex.EncodeToString(pub))
	id := "xfer_0123456789abcdef"
	payloads := map[string][]byte{"中文.txt": bytes.Repeat([]byte("hello"), 1000000), "empty.txt": {}}
	var ids []string
	for name, data := range payloads {
		token := ""
		for off := 0; ; {
			end := min(off+4<<20, len(data))
			q := url.Values{"name": {name}, "id": {token}, "offset": {fmt.Sprint(off)}}
			req := httptest.NewRequest("POST", "/?"+q.Encode(), bytes.NewReader(data[off:end]))
			result, err := a.upload(httptest.NewRecorder(), req)
			if err != nil {
				t.Fatal(err)
			}
			token = result.(xferMap)["id"].(string)
			if end == len(data) {
				break
			}
			off = end
		}
		ids = append(ids, token)
	}
	files, err := a.files(ids)
	if err != nil {
		t.Fatal(err)
	}
	var manifest xferMap
	if err = a.native.call(xferMap{"op": "manifest", "files": files}, &manifest); err != nil {
		t.Fatal(err)
	}
	ticket, _ := json.Marshal(xferMap{"mode": "friend_send", "ticket_id": id, "sender_node_id": "1", "receiver_node_id": "2", "sender_cert_sha256": a.identity.Cert, "receiver_cert_sha256": b.identity.Cert, "receiver_vip": "127.0.0.1", "receiver_port": b.identity.Port, "max_files": 2, "max_bytes": 5000000, "manifest_digest": manifest["manifest_digest"], "issued_at": time.Now().Unix(), "expires_at": time.Now().Unix() + 120})
	args := xferMap{"op": "accept", "payload": string(ticket), "signature": "invalid", "dir": filepath.Join(b.root, "in", id)}
	if b.native.call(args, nil) == nil {
		t.Fatal("invalid signature accepted")
	}
	args["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, ticket))
	if err = b.native.call(args, nil); err != nil {
		t.Fatal("accept", err)
	}
	req := xferRequest{ID: id}
	if err = b.remember(req); err != nil {
		t.Fatal(err)
	}
	b.advanceRequest(req, xferRecord{Status: "cancelled"}, true)
	tasks, err := b.tasks()
	if err != nil || len(tasks) != 1 || tasks[0]["state"] != "cancelled" || len(b.pending()) != 0 {
		t.Fatal("revocation failed", tasks, err)
	}
	if err = b.native.call(args, nil); err != nil {
		t.Fatal("re-accept", err)
	}
	args["op"] = "send"
	args["files"] = files
	if err = a.native.call(args, nil); err != nil {
		t.Fatal("send", err)
	}
	for _, x := range []*xferService{a, b} {
		deadline := time.Now().Add(20 * time.Second)
		for {
			tasks, err := x.tasks()
			if err != nil || len(tasks) != 1 {
				t.Fatal(err, tasks)
			}
			if tasks[0]["state"] == "completed" {
				break
			}
			if tasks[0]["state"] == "failed" || time.Now().After(deadline) {
				t.Fatal(tasks)
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
	for name, data := range payloads {
		f, _ := b.download(id, name)
		if f == nil {
			t.Fatal("missing", name)
		}
		got, err := io.ReadAll(f)
		f.Close()
		if err != nil || sha256.Sum256(got) != sha256.Sum256(data) {
			t.Fatal("checksum", name)
		}
	}
	if f, _ := b.download(id, "../../engine/identity.json"); f != nil {
		t.Fatal("traversal")
	}
}

func TestXferScopeGuards(t *testing.T) {
	s := NewServer(Config{Token: "fixture-cookie"})
	defer s.Close()
	for _, origin := range []string{"http://127.0.0.1.invalid", "http://localhost:9999"} {
		r := httptest.NewRequest("GET", "http://127.0.0.1:8096/api/v1/xfer/capabilities", nil)
		r.RemoteAddr = "127.0.0.1:5555"
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		s.withSecurity(s.mux).ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	x := &xferService{scope: xferScope{User: "1"}, identity: xferIdentity{Node: "2", Cert: "cert"}}
	rec := xferRecord{Status: "ready", Sender: "1"}
	rec.Ticket.Payload = `{"ticket_id":"xfer_0123456789abcdef","sender_node_id":"3","receiver_node_id":"4","sender_cert_sha256":"cert","receiver_vip":"10.0.0.1"}`
	if x.authorize(xferMap{"op": "send"}, "xfer_0123456789abcdef", rec) == nil {
		t.Fatal("wrong node accepted")
	}
}

func TestXferPrivateQueueAndCleanup(t *testing.T) {
	x := xferService{root: t.TempDir()}
	for _, d := range []string{"out", "queue", "in"} {
		if !privateXferDir(filepath.Join(x.root, d)) {
			t.Fatal(d)
		}
	}
	req := xferRequest{ID: "xfer_0123456789abcdef", Files: []string{newToken()}}
	if err := x.remember(req); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(x.root, "out", req.Files[0])
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	recovered := xferService{root: x.root}
	pending := recovered.pending()
	if len(pending) != 1 || pending[0].Files[0] != req.Files[0] {
		t.Fatal("missing queued file")
	}
	recovered.pruneStaging(time.Now().Add(25 * time.Hour))
	if _, err := os.Stat(dir); err != nil {
		t.Fatal("removed active upload")
	}
	recovered.forget(req.ID)
	recovered.pruneStaging(time.Now().Add(25 * time.Hour))
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("stale upload retained")
	}
}

func TestXferLocalAPI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	s := NewServer(Config{Token: "fixture-cookie"})
	defer s.Close()
	mode := domain.ModeFile{Schema: domain.ConfigSchemaVersion, Mode: domain.ModeOnline, Active: domain.ActiveTarget{NodeID: "2", TenantID: "1"}}
	modeRaw, err := json.Marshal(&mode)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "conf"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "conf", "mode.json"), modeRaw, 0600); err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(home, "conf", "credential.json")
	if err := os.WriteFile(cred, []byte(`{"token":"test-only","user_id":"3","tenant_id":"1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	scope, c := currentXferScope()
	if c == nil || scope.Node != "2" {
		t.Fatal("invalid test scope")
	}
	s.xfer.scope = scope
	s.xfer.root = home
	if err := os.MkdirAll(filepath.Join(home, "queue"), 0700); err != nil {
		t.Fatal(err)
	}
	client := func(op, body string) int {
		r := httptest.NewRequest("POST", "http://127.0.0.1:8096/api/v1/xfer/"+op, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:45678"
		r.Header.Set("Origin", "http://127.0.0.1:8096")
		r.Header.Set("X-MyNet-Xfer", "1")
		r.AddCookie(&http.Cookie{Name: AuthCookieName, Value: s.Token()})
		w := httptest.NewRecorder()
		s.withSecurity(s.mux).ServeHTTP(w, r)
		return w.Code
	}
	if client("manifest", `{"files":["../../conf/credential.json"]}`) != 400 {
		t.Fatal("path accepted")
	}
	if client("accept", `{"dir":"/tmp","payload":"untrusted"}`) != 400 {
		t.Fatal("browser accepted as authority")
	}
	if err := os.Remove(cred); err != nil {
		t.Fatal(err)
	}
	if client("tasks", "{}") != 401 || s.xfer.root != "" {
		t.Fatal("logout did not invalidate engine")
	}
}
