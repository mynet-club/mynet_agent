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
	need, done, sample, ok := readDemand(dir, now)
	if !ok {
		return body, signed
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

func readDemand(dir string, now time.Time) (need, done []string, sample string, ok bool) {
	if _, err := os.Stat(filepath.Join(dir, "probe.enabled")); err != nil {
		return nil, nil, "", false
	}
	b, err := os.ReadFile(filepath.Join(dir, "probe.need"))
	if err != nil || len(b) > 2048 {
		return nil, nil, "", false
	}
	fields := strings.Fields(string(b))
	if len(fields) < 2 || len(fields) > 35 || fields[0] != "need-v1" {
		return nil, nil, "", false
	}
	ts, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || ts > now.Unix()+1 || now.Unix()-ts > 35 {
		return nil, nil, "", false
	}

	peers := fields[2:]
	if len(peers) > 0 && strings.HasPrefix(peers[0], "@") {
		sample = peers[0][1:]
		peers = peers[1:]
	}
	if len(peers) > 32 {
		return nil, nil, "", false
	}
	for _, f := range peers {
		id := strings.TrimPrefix(f, "+")
		v, e := strconv.ParseUint(id, 10, 64)
		if e != nil || v == 0 || strconv.FormatUint(v, 10) != id {
			return nil, nil, "", false
		}
		if id == f {
			need = append(need, id)
		} else {
			done = append(done, id)
		}
	}
	// Ordinary discovery owns these peers. Keep completion reports so an
	// earlier signed-index task can still be retired during a transition.
	if len(need) > 0 {
		if data, err := os.ReadFile(filepath.Join(dir, "ordinary.conf")); err == nil {
			ordinary := map[string]bool{}
			for _, line := range strings.Split(string(data), "\n") {
				if id, ok := strings.CutPrefix(line, "peer "); ok {
					ordinary[id] = true
				}
			}
			filtered := need[:0]
			for _, id := range need {
				if !ordinary[id] {
					filtered = append(filtered, id)
				}
			}
			need = filtered
		}
	}
	return need, done, sample, true
}
