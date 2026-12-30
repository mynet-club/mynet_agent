package main

import (
	"encoding/json"
	"slices"

	"github.com/mynet-club/mynet_agent/mynet" // GUARD-OK 组合根仅注入只读状态采集，不调用 CLI 或写操作
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func wireRuntimeStatus(api *localapi.Server) {
	api.NodeStatusJSON = mynet.NodeStatusJSON
	api.DNSHookStatusText = mynet.DNSHookStatusText
}

// Heartbeat and direct Ops callers bypass the local HTTP snapshot cache.
func nativeStatus(argv []string) (map[string]any, error, bool) {
	var data []byte
	var err error
	switch {
	case slices.Equal(argv, []string{"config", "identity", "--json"}):
		data, err = mynet.ConfigIdentityJSON()
	case slices.Equal(argv, []string{"config", "status", "--json"}):
		data, err = mynet.ConfigStatusJSON()
	case slices.Equal(argv, []string{"config", "runtime", "--json"}):
		data, err = mynet.ConfigRuntimeJSON()
	case slices.Equal(argv, []string{"config", "form", "--json"}):
		data, err = mynet.ConfigFormJSON()
	case slices.Equal(argv, []string{"config", "gateway", "--json"}):
		data, err = json.Marshal(utils.GatewayConfigSnapshot())
	case slices.Equal(argv, []string{"proxy", "dns-hook", "domains", "status"}):
		data, err = mynet.DomainBaselineJSON()
	case slices.Equal(argv, []string{"dns", "gateway", "status", "--json"}):
		data, err = mynet.GatewayDNSStatusJSON()
	case slices.Equal(argv, []string{"proxy", "exits", "--json"}):
		data, err = mynet.ProxyExitsJSON()
	case slices.Equal(argv, []string{"metrics", "--json"}):
		data, err = mynet.MetricsJSON()
	case slices.Equal(argv, []string{"node-status", "--json"}), slices.Equal(argv, []string{"node-status", "--json", "--activity"}):
		data, err = mynet.NodeStatusJSON(len(argv) == 3)
	case slices.Equal(argv, []string{"proxy", "dns-hook", "status"}):
		data, err = mynet.DNSHookStatusText()
	default:
		return nil, nil, false
	}
	out := map[string]any{"argv": argv, "stdout": string(data), "stderr": ""}
	if err != nil {
		out["error"] = err.Error()
		out["stderr"] = err.Error()
	}
	return out, err, true
}
