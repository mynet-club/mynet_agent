package provision

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestClientRequest(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/utc/pair-requests" || r.Method != "POST" || r.Header.Get("X-Tenant-ID") != "42" {
			t.Error("unexpected request")
		}
		http.Error(w, "internal details", 503)
	}))
	defer s.Close()
	m := Client{Node: "101", Current: func() bool { return false }}
	if err := m.request("POST", "pair-requests", nil, nil); err != ErrAccount {
		t.Fatal("stale account accepted")
	}
	m.Current = func() bool { return true }
	m.Call = relay(s)
	err := m.request("POST", "pair-requests", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "稍后重试") || strings.Contains(err.Error(), "internal details") {
		t.Fatal("unsafe or missing error")
	}
}

func TestClientProvision(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["provision"] != true || body["transport_id"] != "101" || body["peer_transport_id"] != "102" || body["max_mbps"] != nil || body["byte_limit"] != nil {
			t.Error("unexpected provisioning request")
		}
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(503)
			fmt.Fprint(w, `{"success":false,"error_code":"UTC_SYNC_PENDING"}`)
		case 2:
			fmt.Fprint(w, `{"success":true,"data":{"provisioned":true}}`)
		default:
			fmt.Fprint(w, `{"success":true,"data":{"pair_id":123}}`)
		}
	}))
	defer s.Close()

	m := Client{Call: relay(s), Node: "101", Current: func() bool { return true }}
	if e := m.pair("102"); e != nil {
		t.Fatal(e)
	}
	if m.pair("102") == nil {
		t.Fatal("unconfirmed provisioning accepted")
	}
}

func relay(s *httptest.Server) func(string, string, any) ([]byte, int, error) {
	return func(method, path string, body any) ([]byte, int, error) {
		b, _ := json.Marshal(body)
		r, _ := http.NewRequest(method, s.URL+path, bytes.NewReader(b))
		r.Header.Set("X-Tenant-ID", "42")
		resp, e := s.Client().Do(r)
		if e != nil {
			return nil, 0, e
		}
		defer resp.Body.Close()
		raw, e := io.ReadAll(resp.Body)
		if resp.StatusCode >= 400 {
			e = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return raw, resp.StatusCode, e
	}
}

func TestUnregisteredPeer(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(422)
		fmt.Fprint(w, `{"error_code":"UTC_PEER_NOT_REGISTERED"}`)
	}))
	defer s.Close()
	m := Client{Node: "101", Current: func() bool { return true }, Call: relay(s)}
	err := m.pair("102")
	var failure *responseError
	if !errors.Is(err, errPeerNotRegistered) || !errors.As(err, &failure) || !failure.rejected() {
		t.Fatal(err)
	}
}
