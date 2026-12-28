package upgrade

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"

	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPU10IndexTrust(t *testing.T) {
	old, seed, id, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	next, newSeed, newID, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	scope := IndexScopeV2{Product: "mynet-agent", Channel: "beta"}
	bundle := IndexScopeV2{Product: "mynet-cli", Channel: "beta", Target: PackageTargetV2{OS: "linux", Arch: "amd64", Libc: "glibc"}}
	now := time.Now().UTC().Truncate(time.Second)
	a := strings.Repeat("a", 64)
	header := func() map[string]any {
		return map[string]any{
			"schema": 2, "sequence": 42, "channel": "beta", "issued_at": now.Add(-time.Hour), "expires_at": now.Add(time.Hour), "key_id": id,
			"revocations": map[string]any{"keys": []string{}, "artifacts": []string{}},
		}
	}
	doc, b := header(), header()
	candidate := map[string]any{"sha256": a, "version": "1.0.0", "channel": "beta"}
	doc["package"], doc["candidates"] = scope.Product, []any{candidate}
	b["edition"], b["target"] = bundle.Product, bundle.Target
	b["recommended"] = map[string]any{"mynet-agent": candidate}
	b["installers"] = []any{map[string]any{"sha256": strings.Repeat("b", 64)}}
	var files atomic.Value
	var mismatch atomic.Bool
	serve := func(priv string) {
		data := map[string]string{}
		for sc, m := range map[IndexScopeV2]map[string]any{scope: doc, bundle: b} {
			path, q, domain, _ := sc.endpoint()
			raw, e := json.Marshal(m)
			if e != nil {
				t.Fatal(e)
			}
			key := priv
			if sc == bundle {
				key = seed
			}
			sig, e := SignRawV2(key, domain, raw)
			if e != nil {
				t.Fatal(e)
			}
			data[path+q] = string(raw)
			data[path+".sig"+q] = sig + "\n"
		}
		files.Store(data)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sig") && mismatch.Swap(false) {
			w.Write([]byte("stale"))
			return
		}
		body, ok := files.Load().(map[string]string)[r.URL.RequestURI()]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(body))
	}))
	defer srv.Close()
	keys := []string{old}
	fetch := func(want bool, scopes ...IndexScopeV2) IndexSnapshotV2 {
		t.Helper()
		snap, e := fetchSnapshot(srv.URL, state, scopes, keys, time.Now)
		if (e == nil) != want || (!want && len(snap.pins) > 0) {
			t.Fatalf("want success %v, got %v", want, e)
		}
		return snap
	}
	serve(seed)
	mismatch.Store(true)
	first := fetch(true, scope, bundle)

	if err := first.CheckActivation(state, scope, a, id); err != nil {
		t.Fatal(err)
	}
	if first.CheckActivation(state, bundle, a, id) == nil {
		t.Fatal("cross-scope artifact")
	}
	raw, digest := first.Document(scope)
	raw[0] = '!'
	if again, d := first.Document(scope); again[0] != '{' || d != digest || len(d) != 64 {
		t.Fatal("mutable snapshot")
	}
	doc["sequence"] = 41
	serve(seed)
	fetch(false, scope)
	doc["sequence"] = 42
	doc["issued_at"] = now.Add(-time.Minute)
	serve(seed)
	fetch(false, scope)
	doc["sequence"] = 43
	doc["channel"] = "stable"
	serve(seed)
	fetch(false, scope)
	doc["channel"] = "beta"
	candidate["channel"] = "dev"
	serve(seed)
	fetch(false, scope)
	candidate["channel"] = "beta"
	doc["expires_at"] = now
	serve(seed)
	fetch(false, scope)
	doc["expires_at"] = now.Add(time.Hour)
	doc["key_id"] = newID
	serve(newSeed)
	fetch(false, scope)
	keys = []string{old, next}
	rotated := fetch(true, scope, bundle)
	if first.CheckActivation(state, scope, a, id) == nil {
		t.Fatal("superseded pin")
	}
	if err := rotated.CheckActivation(state, scope, a, newID); err != nil {
		t.Fatal(err)
	}
	doc["sequence"] = 44
	doc["revocations"] = map[string]any{"keys": []string{id}, "artifacts": []string{a}}
	serve(newSeed)
	fetch(false, scope, bundle) // old bundle key revoked, product revocations persist
	doc["sequence"] = 45
	doc["revocations"] = map[string]any{"keys": []string{}, "artifacts": []string{}}
	serve(newSeed)
	latest := fetch(true, scope)
	if latest.CheckActivation(state, scope, a, newID) == nil {
		t.Fatal("revoked artifact")
	}
	doc["sequence"] = 46
	doc["key_id"] = id
	serve(seed)
	fetch(false, scope)
	srv.Close()
	offline := fetch(false, scope)
	trust, e := LoadIndexTrustV2(state)
	if e != nil || !trust.Keys[id] || !trust.Artifacts[a] || trust.CheckedAt.IsZero() || offline.CheckActivation(state, scope, a, id) == nil {
		t.Fatal("offline trust")
	}
}

func TestOpenWrtIndexTransportRetry(t *testing.T) {
	t.Setenv("MYNET_OPENWRT", "1")
	if !IsOpenWrtV2() {
		t.Skip("OpenWrt Linux only")
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			calls.Add(1)
			http.NotFound(w, r)
			return
		}
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", "32")
		}
		_, _ = w.Write([]byte("response"))
	}))
	defer server.Close()
	c, err := newIndexClient(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := c.indexBytes("/test"); err != nil || string(raw) != "response" || calls.Load() != 2 {
		t.Fatalf("retry failed %v", err)
	}
	if _, err := c.indexBytes("/missing"); err == nil || calls.Load() != 3 {
		t.Fatalf("unexpected retry on HTTP error: %v", err)
	}
}
