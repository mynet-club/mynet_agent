package mobilebridge

import (
	"github.com/mynet-club/mynet_agent/mynetd/embedded"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/config"
	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/proxysync"
)

// BindLocalAPI leaves login transactions and socket ownership to the host.
func BindLocalAPI(api *localapi.Server, control *embedded.Runtime) {
	api.DeviceFingerprint = creds.DeviceFingerprint
	api.ProxyLoad = config.LoadProxyIntent
	api.ProxySave = config.SaveProxyIntent
	api.ProxySyncPlugin = proxysync.SyncPluginProxyFromPolicy
	api.ProxyPluginExits = proxysync.PluginExits
	api.GatewayStatus = func() map[string]any { return embedded.GatewayStatusMap(control.Status()) }
}
