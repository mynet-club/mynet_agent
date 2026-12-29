//go:build !windows

package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProcdStopBeforeSwitch(t *testing.T) {
	for _, tc := range []struct {
		result string
		ok     bool
	}{
		{"0", false}, {"1", true}, {"2", false},
	} {
		path := filepath.Join(t.TempDir(), "service")
		if err := os.WriteFile(path, []byte("#!/bin/sh\n[ \"$1\" = stop ] && exit 0\nexit "+tc.result+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := stopProcdV2(ctx, path)
		cancel()
		if (err == nil) != tc.ok {
			t.Fatalf("running exit %s: %v", tc.result, err)
		}
	}
}
