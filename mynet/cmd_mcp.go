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
	client := &http.Client{Timeout: 30 * time.Second}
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
			Method string `json:"method"`
			Params struct {
				Name      string `json:"name"`
				Arguments struct {
					Confirm bool `json:"confirm"`
				} `json:"arguments"`
			} `json:"params"`
		}
		transport := client
		if json.Unmarshal(line, &req) == nil && req.Method == "tools/call" && req.Params.Name == "remote_upgrade" && req.Params.Arguments.Confirm {
			transport = &http.Client{Timeout: 320 * time.Second}
		}
		resp, err := transport.Post(endpoint, "application/json", bytes.NewReader(line))
		if err != nil {
			fmt.Fprintf(errOut, "mynet mcp bridge error: %v\n", err)
			fmt.Fprintf(out, `{"jsonrpc":"2.0","error":{"code":-32000,"message":%q}}`+"\n", "mynetd local MCP unreachable: "+err.Error())
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		_ = resp.Body.Close()
		if readErr != nil {
			fmt.Fprintf(errOut, "mynet mcp read error: %v\n", readErr)
			continue
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 {
			continue
		}
		_, _ = out.Write(trimmed)
		_, _ = out.Write([]byte("\n"))
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(errOut, "mynet mcp stdin error: %v\n", err)
		return 1
	}
	return 0
}
