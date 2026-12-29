//go:build sglab

package main

import (
	"encoding/json"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func init() {
	uiCommand = func(args []string) bool {
		if len(args) == 0 || args[0] != "__web" && args[0] != "__rpc" {
			return false
		}
		path, e := os.Executable()
		check(e)
		rpc := func(a []string, body string) (map[string]any, error) {
			conn, err := net.DialTimeout("unix", filepath.Join(filepath.Dir(path), "sg.sock"), 2*time.Second)
			if err != nil {
				return nil, err
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(40 * time.Second))
			if body == "" {
				body = "{}"
			}
			err = json.NewEncoder(conn).Encode(map[string]any{"op": a[len(a)-1], "body": json.RawMessage(body)})
			if err != nil {
				return nil, err
			}
			var out map[string]any
			err = json.NewDecoder(conn).Decode(&out)
			return out, err
		}
		if args[0] == "__rpc" {
			require(len(args) == 2, "missing op")
			body, e := io.ReadAll(io.LimitReader(os.Stdin, 262145))
			check(e)
			out, e := rpc(args, string(body))
			check(e)
			check(json.NewEncoder(os.Stdout).Encode(out))
			return true
		}
		s := &localapi.Server{ExecStdin: func(argv []string, body string) (map[string]any, error) {
			out, err := rpc(argv, body)
			if err != nil {
				return nil, err
			}
			raw, err := json.Marshal(out)
			return map[string]any{"stdout": string(raw)}, err
		}}
		mux := http.NewServeMux()
		mux.Handle("/api/v1/smart-gateway/", s.GatewayLabHandler())
		addr := "127.0.0.1:18769"
		if len(args) == 2 && args[1] == "--luci" {
			addr = "127.0.0.1:8096"
		}
		check(http.ListenAndServe(addr, mux))
		return true
	}
}
