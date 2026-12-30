//go:build mynet_xfer && cgo

package localapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// The optional user-session panel delegates authentication to the installed
// Agent. It never opens the privileged credential store or exposes a relay.
type desktopTransferClient struct {
	home string
	http *http.Client
}

func (d *desktopTransferClient) request(ctx context.Context, method, path string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://127.0.0.1:8096/api/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := d.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	return b, res.StatusCode, err
}
func (d *desktopTransferClient) read(path string) (json.RawMessage, error) {
	b, status, err := d.request(context.Background(), "GET", path, nil)
	var env struct {
		Success bool
		Data    json.RawMessage
	}
	if err != nil || status != 200 || json.Unmarshal(b, &env) != nil || !env.Success {
		return nil, errXferScope
	}
	return env.Data, nil
}
func (d *desktopTransferClient) scope() (xferScope, *mcpCredential) {
	b, err := d.read("config/identity")
	var data xferMap
	if err != nil || json.Unmarshal(b, &data) != nil || data["logged_in"] != true {
		return xferScope{}, nil
	}
	user, tenant, node := anyToString(data["user_id"]), anyToString(data["tenant_id"]), anyToString(data["node_id"])
	if user == "" || tenant == "" || node == "" {
		return xferScope{}, nil
	}
	return xferScope{user, tenant, tenant, node}, &mcpCredential{UserID: user, TenantID: tenant}
}

// RunTransferPanel serves only Xfer routes on a dedicated loopback port.
func RunTransferPanel(ctx context.Context) error {
	root, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	d := &desktopTransferClient{home: filepath.Join(root, "MyNet Xfer"), http: &http.Client{
		Timeout: 15 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if err = os.MkdirAll(d.home, 0700); err != nil {
		return err
	}
	if st, e := os.Lstat(d.home); e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("快传目录需仅当前用户可访问")
	}
	s := NewServer(Config{})
	defer s.Close()
	s.xfer.companion = d
	s.Ops = func(argv []string) (any, error) {
		if len(argv) != 2 || argv[0] != "node-status" || argv[1] != "--json" {
			return nil, errXferInput
		}
		b, err := d.read("node-status")
		return xferMap{"stdout": string(b)}, err
	}
	s.Relay = func(ctx context.Context, method, path string, body []byte) ([]byte, int, error) {
		return d.request(ctx, method, "relay?path="+url.QueryEscape(path), body)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/xfer/", s.handleXfer)
	h := &http.Server{Addr: "127.0.0.1:54194", Handler: s.withSecurity(mux), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute}
	stop := context.AfterFunc(ctx, func() { h.Close() })
	defer stop()
	// Restore only an existing profile. A fresh installation must first open Xfer.
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	go func() {
		defer close(done)
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-run.Done():
				return
			case <-timer.C:
				scope, c := s.transferScope()
				if c != nil {
					data, _ := json.Marshal(scope)
					dir := filepath.Join(d.home, "var", "xfer", fmt.Sprintf("%x", sha256.Sum256(data)), "engine")
					if st, e := os.Lstat(dir); e == nil && st.IsDir() && run.Err() == nil {
						s.xfer.mu.Lock()
						if s.xfer.root == "" {
							_ = s.xferStart(run, scope, c)
						}
						s.xfer.mu.Unlock()
					}
				}
				timer.Reset(30 * time.Second)
			}
		}
	}()
	err = h.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
