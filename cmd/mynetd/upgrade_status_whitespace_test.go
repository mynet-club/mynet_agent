package main

import (
	"context"
	"testing"
)

func TestStatusV2CLIWhitespace(t *testing.T) {
	for _, tc := range []struct {
		out     string
		enabled bool
	}{
		{"null", false}, {"null\n", false}, {" null\r\n", false}, {"{\"phase\":\"staged\"}\n", true},
	} {
		m := upgradeManager{ops: func(args []string) (any, error) { return map[string]any{"stdout": tc.out}, nil }}
		_, enabled, err := m.StatusV2(context.Background())
		if enabled != tc.enabled || err != nil {
			t.Errorf("%q enabled=%t err=%v", tc.out, enabled, err)
		}
	}
}
