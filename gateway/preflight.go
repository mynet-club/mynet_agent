package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/coder/websocket"
)

const probeProtocol = "mynet.preflight.v1"

var probeNonce = regexp.MustCompile("^[0-9a-f]{64}$")

// One ping, one signed pong. No node ID, presence, commands or user session.
func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	entryInfo, ok := r.Context().Value(entryKey{}).(entry)
	if !ok || entryInfo.cert == "" || entryInfo.external == "" || entryInfo.version == "" {
		w.WriteHeader(403)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{probeProtocol}})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != probeProtocol {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	conn.SetReadLimit(256)
	typ, data, err := conn.Read(ctx)
	var ping struct {
		Type      string `json:"t"`
		Challenge string `json:"challenge"`
	}
	if err != nil || typ != websocket.MessageText || json.Unmarshal(data, &ping) != nil || ping.Type != "ping" || !probeNonce.MatchString(ping.Challenge) {
		return
	}
	target, err := s.resolveUpstream("/api/v1/gateway/preflight/verify?challenge=" + ping.Challenge)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, "GET", target.String(), nil)
	if err != nil {
		return
	}
	s.forwardEntry(req)
	req.Header.Set("X-MyNet-Hop-Probe", "wss")
	resp, err := nodeUpstreamClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var result struct {
		Data struct {
			Proof string `json:"proof"`
		} `json:"data"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&result) != nil || result.Data.Proof == "" {
		return
	}
	pong, _ := json.Marshal(map[string]string{"t": "pong", "proof": result.Data.Proof})
	if conn.Write(ctx, websocket.MessageText, pong) == nil {
		conn.Close(websocket.StatusNormalClosure, "done")
	}
}
