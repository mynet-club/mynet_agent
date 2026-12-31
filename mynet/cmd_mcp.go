package mynet

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const defaultLocalMCPEndpoint = "http://127.0.0.1:8096/mcp"

// cmdMCP 提供极薄的 MCP stdio 桥接：将 stdin/stdout 的 JSON-RPC 行转发到常驻 mynetd 的 /mcp 端点。
// 用法：mynet mcp serve --stdio [--endpoint http://127.0.0.1:8096/mcp]
func cmdMCP(args []string) int {
	if len(args) < 1 || args[0] != "serve" {
		fmt.Fprintln(os.Stderr, "用法: mynet mcp serve --stdio [--endpoint http://127.0.0.1:8096/mcp]")
		return 2
	}
	endpoint := strings.TrimSpace(os.Getenv("MYNET_MCP_ENDPOINT"))
	if endpoint == "" {
		endpoint = defaultLocalMCPEndpoint
	}
	stdio := false
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--stdio":
			stdio = true
		case "--endpoint":
			if i+1 < len(args) {
				endpoint = strings.TrimSpace(args[i+1])
				i++
			}
		}
	}
	if !stdio {
		fmt.Fprintln(os.Stderr, "mynet mcp serve 目前仅支持 --stdio 模式（HTTP 模式由 mynetd 直接在 127.0.0.1:8096/mcp 提供）")
		return 2
	}
	return runMCPStdioBridge(endpoint, os.Stdin, os.Stdout, os.Stderr)
}

func runMCPStdioBridge(endpoint string, in io.Reader, out io.Writer, errOut io.Writer) int {
	// A redirect must never replay an operation or forward its arguments.
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		// A confirmed remote upgrade may spend minutes fetching a signed archive.
		// Never replay it after a lost receipt.
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string `json:"name"`
				Arguments struct {
					Confirm bool `json:"confirm"`
				} `json:"arguments"`
			} `json:"params"`
		}
		transport := client
		if json.Unmarshal(line, &req) == nil && req.Method == "tools/call" && req.Params.Name == "remote_upgrade" && req.Params.Arguments.Confirm {
			long := *client
			long.Timeout = 320 * time.Second
			transport = &long
		}
		notification := len(req.ID) == 0 && req.Method != ""
		fail := func(message string) {
			fmt.Fprintln(errOut, message)
			if !notification {
				_ = json.NewEncoder(out).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"error": map[string]any{"code": -32000, "message": message},
				})
			}
		}
		resp, err := transport.Post(endpoint, "application/json", bytes.NewReader(line))
		if err != nil {
			fail("mynetd local MCP unreachable or timed out; verify before retrying")
			continue
		}
		const limit = 4 * 1024 * 1024
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		_ = resp.Body.Close()
		if notification {
			continue
		}
		var envelope struct {
			Version string          `json:"jsonrpc"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
		}
		var compact bytes.Buffer
		if readErr != nil || len(body) > limit || json.Unmarshal(body, &envelope) != nil ||
			envelope.Version != "2.0" || (envelope.Result == nil && envelope.Error == nil) ||
			json.Compact(&compact, body) != nil {
			fail(fmt.Sprintf("invalid or incomplete local MCP response (HTTP %d); verify before retrying", resp.StatusCode))
			continue
		}
		compact.WriteByte('\n')
		if _, err := compact.WriteTo(out); err != nil {
			return 1
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(errOut, "mynet mcp stdin error: %v\n", err)
		return 1
	}
	return 0
}
