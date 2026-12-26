package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Resolve once and connect to the checked address. TLS still checks the
// requested hostname. Do not send session headers or use a system proxy.
func publicGatewayDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil || port != "443" {
		return nil, errors.New("invalid gateway port")
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if e != nil {
		return nil, e
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
			continue
		}
		conn, e := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if e == nil {
			return conn, nil
		}
	}
	return nil, errors.New("no reachable public address")
}

func (s *Server) handleGatewayPreflight(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	var in struct {
		Domain  string `json:"domain"`
		Tenant  string `json:"tenant_id"`
		Version int64  `json:"policy_version"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&in) != nil {
		w.WriteHeader(400)
		return
	}
	tr := &http.Transport{DialContext: publicGatewayDial, DisableKeepAlives: true}
	proof, e := utils.ProbeCandidate(r.Context(), &http.Client{Transport: tr, Timeout: 10 * time.Second}, in.Domain, in.Tenant, in.Version)
	if e != nil {
		writeJSON(w, 422, map[string]any{"success": false, "message": e.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": map[string]any{"receipts": proof.Receipts, "console_verified": true, "https_verified": true, "wss_verified": true, "instance_id": proof.Instance, "certificate_id": proof.Certificate, "expires_at": proof.Expires}})
}
