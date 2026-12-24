package bundle

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestProjectionBarrier(t *testing.T) {
	b, err := os.ReadFile("../../testdata/bundle-envelope-v2/gnb-minimal.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"cancel", "changed", "success", "interleaved"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			path := filepath.Join(t.TempDir(), "bundle.json")
			var cache Cache
			held, retired, committed := false, false, false
			target := Target{Node: "1001", Path: path, Mode: 0600,
				Check: func() error {
					if retired {
						return errors.New("changed")
					}
					return nil
				},
				LockProjection: func(context.Context) (func(), error) {
					held = true
					if scenario == "cancel" {
						cancel()
					}
					if scenario == "changed" {
						retired = true
					}
					return func() { held = false }, nil
				},
				Commit: func(string) error {
					if !held {
						t.Fatal("commit outside lock")
					}
					committed = true
					return nil
				}}
			updated, e := cache.Sync(ctx, target, false, func(context.Context, string) (int, string, []byte, error) {
				if held {
					t.Fatal("locked during network request")
				}
				if scenario == "interleaved" {
					if e := WriteAtomic(path, []byte("newer"), 0600); e != nil {
						t.Fatal(e)
					}
				}
				return http.StatusOK, "first", b, nil
			})
			ok := scenario == "success"
			if held || committed != ok || updated != ok || (e == nil) != ok {
				t.Fatalf("updated=%t committed=%t held=%t err=%v", updated, committed, held, e)
			}
			raw, e := os.ReadFile(path)
			switch scenario {
			case "success":
				if e != nil || string(raw) != string(b) {
					t.Fatal("missing projection")
				}
			case "interleaved":
				if string(raw) != "newer" {
					t.Fatal("overwrote concurrent commit")
				}
			default:
				if !os.IsNotExist(e) {
					t.Fatal("retired projection wrote to disk")
				}
			}
		})
	}
}

func TestReject304AfterCacheReplacement(t *testing.T) {
	b, err := os.ReadFile("../../testdata/bundle-envelope-v2/gnb-minimal.json")
	if err != nil {
		t.Fatal(err)
	}
	var cache Cache
	target := Target{Node: "1001", Path: filepath.Join(t.TempDir(), "bundle.json"), Mode: 0600, Check: func() error { return nil }, Commit: func(string) error { return nil }}
	ctx := context.Background()
	_, err = cache.Sync(ctx, target, false, func(context.Context, string) (int, string, []byte, error) { return 200, "old", b, nil })
	if err != nil {
		t.Fatal(err)
	}
	_, err = cache.Sync(ctx, target, false, func(_ context.Context, tag string) (int, string, []byte, error) {
		if tag != "old" {
			t.Fatal("missing validator")
		}
		if e := os.Remove(target.Path); e != nil {
			t.Fatal(e)
		}
		return 304, "", nil, nil
	})
	if err == nil {
		t.Fatal("accepted 304 with missing cache")
	}
}
