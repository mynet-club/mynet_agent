package main

import (
	"github.com/mynet-club/mynet_agent/mynet" // GUARD-OK 组合根仅注入只读状态采集，不调用 CLI 或写操作
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

func wireRuntimeStatus(api *localapi.Server) {
	api.NodeStatusJSON = mynet.NodeStatusJSON
	api.DNSHookStatusText = mynet.DNSHookStatusText
}
