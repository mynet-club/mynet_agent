package nodehttp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Keep the original encoding and key order. The backend removes node_monitor
// before verifying the signature, so append identical data to both bodies.
func (s *sampler) probeDemand(dir string, body, signed []byte, now time.Time) ([]byte, []byte) {
	if dir == "" || !json.Valid(body) || !json.Valid(signed) || !bytes.HasSuffix(body, []byte("}")) || !bytes.HasSuffix(signed, []byte("}")) {
		return body, signed
	}
	if _, err := os.Stat(filepath.Join(dir, "probe.enabled")); err != nil {
		return body, signed
	}
	b, err := os.ReadFile(filepath.Join(dir, "probe.need"))
	if err != nil || len(b) > 2048 {
		return body, signed
	}
	fields := strings.Fields(string(b))
	if len(fields) < 2 || len(fields) > 35 || fields[0] != "need-v1" {
		return body, signed
	}
	ts, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || ts > now.Unix()+1 || now.Unix()-ts > 35 {
		return body, signed
	}
	var need, done []string
	var sample string
	peers := fields[2:]
	if len(peers) > 0 && strings.HasPrefix(peers[0], "@") {
		sample = peers[0][1:]
		peers = peers[1:]
	}
	if len(peers) > 32 {
		return body, signed
	}
	for _, f := range peers {
		id := strings.TrimPrefix(f, "+")
		v, e := strconv.ParseUint(id, 10, 64)
		if e != nil || v == 0 {
			return body, signed
		}
		if id == f {
			need = append(need, id)
		} else {
			done = append(done, id)
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return body, signed
	}
	var names []string
	for _, a := range addrs {
		names = append(names, a.String())
	}
	sort.Strings(names)
	digest := sha256.Sum256([]byte(strings.Join(names, ",")))
	nat, until := s.classify(sample, addrs, now)
	data, _ := json.Marshal(struct {
		NAT      string   `json:"nat,omitempty"`
		NATUntil int64    `json:"nat_until,omitempty"`
		Ready    bool     `json:"ready"`
		Epoch    string   `json:"epoch"`
		Need     []string `json:"need,omitempty"`
		Done     []string `json:"done,omitempty"`
	}{nat, until, true, fmt.Sprintf("%x", digest[:8]), need, done})
	appendField := func(b []byte) []byte {
		out := bytes.Clone(b[:len(b)-1])
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = append(out, []byte(`"probe":`)...)
		out = append(out, data...)
		return append(out, '}')
	}
	return appendField(body), appendField(signed)
}
