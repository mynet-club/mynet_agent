package nodehttp

import (
	"net/http"
	"testing"
)

func TestAuthTrackerThresholdAndReset(t *testing.T) {
	var tr AuthTracker
	if tr.Record(http.StatusUnauthorized, false) {
		t.Fatal("first 401 should not trigger reload")
	}
	if !tr.Record(http.StatusUnauthorized, false) {
		t.Fatal("second consecutive 401 should trigger reload")
	}
	if tr.Record(http.StatusOK, false) {
		t.Fatal("200 should not trigger reload")
	}
	if tr.Record(http.StatusUnauthorized, false) {
		t.Fatal("200 must reset 401 streak")
	}
	if tr.Record(http.StatusUnauthorized, true) {
		t.Fatal("clock-skew retried 401 must not count toward key reload")
	}
	tr.Reset()
	if tr.Record(http.StatusUnauthorized, false) {
		t.Fatal("Reset must clear streak")
	}
}

func TestCanRetryAfterKeyRotation(t *testing.T) {
	if !CanRetryAfterKeyRotation(http.MethodGet, nil, nil, false) {
		t.Fatal("unconditional GET without pinned signer should be retryable")
	}
	if CanRetryAfterKeyRotation(http.MethodPost, nil, nil, false) {
		t.Fatal("POST must not retry after key rotation")
	}
	if CanRetryAfterKeyRotation(http.MethodGet, []byte("{}"), nil, false) {
		t.Fatal("GET with body must not retry")
	}
	if CanRetryAfterKeyRotation(http.MethodGet, nil, map[string]string{"If-None-Match": "etag"}, false) {
		t.Fatal("conditional GET with If-None-Match must not retry")
	}
	if CanRetryAfterKeyRotation(http.MethodGet, nil, nil, true) {
		t.Fatal("request pinned to prior bundle signer must not retry")
	}
}
