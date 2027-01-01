package mynet

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const forwardFile = "firewall.mynet.forward.nft"
const forwardOwner = "# mynet-managed-forward-v1\n"

// Only the host administrator can opt in by reserving this chain, adding a
// jump at the intended point in the host policy and installing the owned file.
// An accept in our own base chain cannot override a drop in another base chain.
func forwardArtifact(dev, wan string) (string, error) {
	if _, err := FirewallReplayRules(dev, wan); err != nil {
		return "", err
	}
	body := forwardOwner + "flush chain inet filter mynet_forward_v1\n"
	if dev == "" || wan == "" {
		return body, nil
	}
	if dev == wan {
		return "", fmt.Errorf("出口与隧道重名 %q", dev)
	}
	const add = "add rule inet filter mynet_forward_v1 "
	body += fmt.Sprintf(add+"iifname %q oifname %q meta nfproto ipv4 fib saddr oifname %q ct state { new, established, related } counter accept comment \"mynet-managed-egress-v1\"\n", dev, wan, dev)
	body += fmt.Sprintf(add+"iifname %q oifname %q meta nfproto ipv4 ct state { established, related } counter accept comment \"mynet-managed-return-v1\"\n", wan, dev)
	return body, nil
}

func syncForwardArtifact(home, dev, wan string) error {
	path := filepath.Join(home, "scripts", forwardFile)
	old, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(old), forwardOwner) {
		return fmt.Errorf("拒绝覆盖非托管文件 %s", path)
	}
	body, err := forwardArtifact(dev, wan)
	if err != nil {
		return err
	}
	if string(old) == body {
		return nil
	}
	return writeFirewallArtifact(path, []byte(body), 0644)
}

// Only diagnose a mismatch when every rule in the default-drop base chain
// is a simple exact interface allow. Sets, jumps, wildcards and other policies
// need independent evaluation. Never edit a host's unmarked firewall rules.
func staleForwardBindings(raw []byte, dev, wan string) bool {
	if dev == "" || wan == "" || dev == wan {
		return false
	}
	type entry struct {
		Family, Table, Name, Chain, Hook, Policy string
		Expr                                     []map[string]json.RawMessage
	}
	var doc struct {
		Nftables []struct{ Chain, Rule *entry }
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	drop, in, out := false, false, false
	for _, v := range doc.Nftables {
		if c := v.Chain; c != nil && c.Family == "inet" && c.Table == "filter" && c.Name == "forward" && c.Hook == "forward" && c.Policy == "drop" {
			drop = true
		}
		r := v.Rule
		if r == nil || r.Family != "inet" || r.Table != "filter" || r.Chain != "forward" {
			continue
		}
		key, name := "", ""
		accept := false
		for _, e := range r.Expr {
			if len(e) != 1 {
				return false
			}
			if _, ok := e["counter"]; ok {
				continue
			}
			if _, ok := e["accept"]; ok {
				accept = true
				continue
			}
			var m struct {
				Left      struct{ Meta struct{ Key string } }
				Op, Right string
			}
			if key != "" || json.Unmarshal(e["match"], &m) != nil || m.Op != "==" || m.Right == "" || strings.ContainsAny(m.Right, "*?\\") {
				return false
			}
			key, name = m.Left.Meta.Key, m.Right
		}
		if !accept || (key != "iifname" && key != "oifname") {
			return false
		}
		if key == "iifname" {
			in = in || name == dev
			out = out || name == wan
		} else {
			in = in || name == wan
			out = out || name == dev
		}
	}
	return drop && (!in || !out)
}

func forwardWarning(dev, wan string) string {
	if dev == "" || wan == "" || !cmdExists("nft") {
		return ""
	}
	raw, err := runCapture("nft", "-j", "list", "chain", "inet", "filter", "forward")
	if err != nil || !staleForwardBindings([]byte(raw), dev, wan) {
		return ""
	}
	return fmt.Sprintf("inet filter forward 默认丢弃，未双向放行 %s ↔ %s，请核对宿主机接口绑定", dev, wan)
}
