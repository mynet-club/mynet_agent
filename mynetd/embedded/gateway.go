package embedded

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd"
	"github.com/mynet-club/mynet_agent/mynetd/bundle"
)

// ListNodes uses the process holding the local API lease, which can be
// different from the UI process during a tunnel handoff.
func ListNodes() map[string]any {
	hc := &http.Client{Timeout: 15 * time.Second}
	resp, err := hc.Get("http://" + mynetd.DefaultLocalAPI + "/api/v1/config/cloud")
	if err != nil {
		return failure("请求本机 localapi 失败: " + err.Error())
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return failure("读取节点列表失败: " + err.Error())
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return failure(fmt.Sprintf("获取节点列表失败 (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body))))
	}
	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return failure("解析节点列表失败: " + err.Error())
	}
	return map[string]any{"ok": true, "data": parsed}
}

func WriteGateways(home string, gateways []string, normalize func(string) string) error {
	confDir := filepath.Join(home, "conf")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		return err
	}
	var cleaned []string
	for _, g := range gateways {
		if norm := normalize(g); norm != "" {
			cleaned = append(cleaned, norm)
		}
	}
	body, err := json.MarshalIndent(cleaned, "", "  ")
	if err != nil {
		return err
	}
	return bundle.WriteAtomic(filepath.Join(confDir, "gateways.json"), append(body, '\n'), 0o644)
}

func ChangeIdentity(args []string, gateway string, change func(func() error) (uint64, error), save func(string) error, execute Execute) (out, stderr string, rc int, generation uint64) {
	generation, err := change(func() error {
		if gateway != "" {
			if e := save(gateway); e != nil {
				return e
			}
		}
		out, stderr, rc = execute(args)
		return nil
	})
	if err != nil {
		return "", err.Error(), 1, 0
	}
	return
}
