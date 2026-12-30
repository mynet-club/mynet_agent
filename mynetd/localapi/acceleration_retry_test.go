package localapi

import (
	"net/http"
	"testing"
	"time"
)

func TestAccelerationRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		code        int
		value, want string
	}{
		{429, "120", "120"},
		{429, time.Unix(0, 0).UTC().Format(http.TimeFormat), "0"},
		{429, "invalid", ""},
		{401, "90", ""},
	} {
		dst := make(http.Header)
		forwardCloudRetryAfter(dst, &http.Response{StatusCode: tc.code, Header: http.Header{"Retry-After": {tc.value}}})
		if got := dst.Get("Retry-After"); got != tc.want {
			t.Errorf("status %d header %q got %q", tc.code, tc.value, got)
		}
	}
}
