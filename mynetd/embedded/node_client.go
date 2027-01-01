package embedded

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/keys"
	"github.com/mynet-club/mynet_agent/mynetd/nodehttp"
	"github.com/mynet-club/mynet_agent/shared/probe"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

const (
	bundlePath    = "/api/v1/node/bundle"
	heartbeatPath = "/api/v1/node/heartbeat"
	devInfoPath   = "/api/v1/node/deviceinfo"
)

type nodeIdentity struct {
	nodeID string
	signer *keys.NodeFaceSigner
}

type VPNStats struct {
	Running     bool
	LocalIP     string
	PeersOnline int
	PeersTotal  int
	RxBytes     uint64
	TxBytes     uint64
	StartedAt   int64
}

// Field order strictly matches mynet_agent/cmd/mynetd/heartbeat.go & HeartbeatRequest.php.
type heartbeatPayload struct {
	NodeID          int64        `json:"node_id"`
	Timestamp       int64        `json:"timestamp"`
	CPUUsage        float64      `json:"cpu_usage"`
	MemoryUsage     float64      `json:"memory_usage"`
	DiskUsage       float64      `json:"disk_usage"`
	ConnectionCount int          `json:"connection_count"`
	VPNInterfaces   []vpnIfaceHB `json:"vpn_interfaces,omitempty"`
	NodeMonitor     *nodeMonitor `json:"node_monitor,omitempty"`
}

type vpnIfaceHB struct {
	Type       string `json:"type"`
	Ifname     string `json:"ifname"`
	Status     string `json:"status"`
	IP         string `json:"ip,omitempty"`
	PeersCount int    `json:"peers_count,omitempty"`
}

type nodeMonitor struct {
	NodeSelf nodeSelf `json:"node_self"`
}

type nodeSelf struct {
	IsRunning      bool   `json:"is_running"`
	ConnectedPeers int    `json:"connected_peers"`
	TotalPeers     int    `json:"total_peers"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	LastActiveAt   int64  `json:"last_active_at"`
	RxBytes        uint64 `json:"rx_bytes"`
	TxBytes        uint64 `json:"tx_bytes"`
}

func loadNodeIdentity(dir, nodeID string) (*nodeIdentity, error) {
	_, signer, err := keys.LoadSessionSigner(dir, nodeID, true)
	if err != nil {
		return nil, ErrInactive
	}
	return &nodeIdentity{nodeID: nodeID, signer: signer}, nil
}

type nodeHTTPClient struct {
	hc           *http.Client
	relay        nodehttp.Client
	current      func() bool
	authTracker  nodehttp.AuthTracker
	onAuthReload func()
}

func (c *nodeHTTPClient) doSigned(
	ctx context.Context,
	id *nodeIdentity,
	gateways []string,
	method, backPath string,
	sendBody, signBody []byte,
	extra map[string]string,
) (int, http.Header, []byte, error) {
	bases, err := nodehttp.Bases(gateways)
	if err != nil {
		return 0, nil, nil, err
	}
	code, hdr, raw, retried, err := c.relay.Do(ctx, c.hc, bases, nodehttp.Request{
		Node: id.nodeID, Sign: id.signer.Sign, Current: c.current,
		Method: method, Path: backPath, Body: sendBody, SignedBody: signBody, Headers: extra,
	}, true)
	if err == nil && backPath != probe.SyncPath && c.authTracker.Record(code, retried) && c.onAuthReload != nil {
		c.authTracker.Reset()
		c.onAuthReload()
	}
	return code, hdr, raw, err
}

func encodeNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (c *nodeHTTPClient) sendHeartbeat(ctx context.Context, id *nodeIdentity, gateways []string, st VPNStats, ifname string) (string, error) {
	nid, err := strconv.ParseInt(id.nodeID, 10, 64)
	if err != nil {
		return "", fmt.Errorf("invalid node_id %q: %w", id.nodeID, err)
	}
	now := time.Now().Unix()
	uptime := int64(0)
	if st.Running && st.StartedAt > 0 && now >= st.StartedAt {
		uptime = now - st.StartedAt
	}
	statusStr := "down"
	if st.Running {
		statusStr = "up"
	}
	ifaces := []vpnIfaceHB{{
		Type:       "gnb",
		Ifname:     ifname,
		Status:     statusStr,
		IP:         st.LocalIP,
		PeersCount: st.PeersOnline,
	}}
	base := heartbeatPayload{
		NodeID:          nid,
		Timestamp:       now,
		CPUUsage:        0,
		MemoryUsage:     0,
		DiskUsage:       0,
		ConnectionCount: st.PeersOnline,
		VPNInterfaces:   ifaces,
	}
	signBody, err := encodeNoEscape(base)
	if err != nil {
		return "", err
	}
	full := base
	full.NodeMonitor = &nodeMonitor{
		NodeSelf: nodeSelf{
			IsRunning:      st.Running,
			ConnectedPeers: st.PeersOnline,
			TotalPeers:     st.PeersTotal,
			UptimeSeconds:  uptime,
			LastActiveAt:   now,
			RxBytes:        st.RxBytes,
			TxBytes:        st.TxBytes,
		},
	}
	sendBody, err := encodeNoEscape(full)
	if err != nil {
		return "", err
	}
	code, _, raw, err := c.doSigned(ctx, id, gateways, http.MethodPost, heartbeatPath, sendBody, signBody, nil)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return "", fmt.Errorf("heartbeat HTTP %d", code)
	}
	var resp struct {
		ObservedIP string `json:"observed_ip"`
	}
	_ = json.Unmarshal(raw, &resp)
	return strings.TrimSpace(resp.ObservedIP), nil
}

func (c *nodeHTTPClient) reportDeviceInfo(ctx context.Context, id *nodeIdentity, gateways []string, deviceName, platform string) error {
	if deviceName == "" {
		deviceName = platform
	}
	payload := map[string]any{
		"hostname":      deviceName,
		"os":            platform,
		"arch":          runtime.GOARCH,
		"agent_version": platform + "-" + utils.AppVersion,
	}
	// Android supplies Build.MANUFACTURER and Build.MODEL, not a user label.
	// Never project the iOS user-assigned device name as a hardware model.
	if platform == "android" && len(deviceName) <= 255 {
		payload["device_model"] = deviceName
	}
	body, err := encodeNoEscape(payload)
	if err != nil {
		return err
	}
	code, _, _, err := c.doSigned(ctx, id, gateways, http.MethodPatch, devInfoPath, body, body, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("deviceinfo HTTP %d", code)
	}
	return nil
}
