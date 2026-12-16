package main

import (
	"encoding/json"
	"flag"
	"fmt"

	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

func main() {
	asJSON := flag.Bool("json", false, "output protocol_version, tools_digest, and tools_count as JSON")
	flag.Parse()

	if *asJSON {
		out := map[string]any{
			"protocol_version": localapi.MCPProtocolVersion(),
			"tools_digest":     localapi.MCPToolsDigest(),
			"tools_count":      localapi.MCPToolsCount(),
		}
		raw, _ := json.Marshal(out)
		fmt.Println(string(raw))
		return
	}
	fmt.Println(localapi.MCPToolsDigest())
}
