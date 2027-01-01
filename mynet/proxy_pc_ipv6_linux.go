package mynet

import (
	"bytes"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

func applyPCIPv6Guard(g *pcIPv6Guard, enable bool) error {
	if enable && nftIPv6Ready() {
		return nil
	}
	// Keep the existing atomic transaction for setup, drift repair and teardown.
	return g.apply("linux", enable, func(argv []string, in string) (string, error) { return runProxyFirewall(false, argv, in) })
}

// A failed or incomplete read must never be interpreted as a valid block.
func nftIPv6Ready() bool {
	c := new(nftables.Conn)
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyIPv6)
	if err != nil {
		return false
	}
	var table *nftables.Table
	for _, t := range tables {
		if t.Family == nftables.TableFamilyIPv6 && t.Name == "mynet_pc_v6" && t.Flags == 0 {
			table = t
			break
		}
	}
	if table == nil {
		return false
	}
	chains, err := c.ListChainsOfTableFamily(table.Family)
	if err != nil {
		return false
	}
	seen := map[string]bool{}
	for _, ch := range chains {
		if ch.Table == nil || ch.Table.Family != table.Family || ch.Table.Name != table.Name {
			continue
		}
		hook, key := nftables.ChainHookInput, expr.MetaKeyIIFNAME
		switch ch.Name {
		case "output":
			hook, key = nftables.ChainHookOutput, expr.MetaKeyOIFNAME
		case "input":
		default:
			continue
		}
		if ch.Type != nftables.ChainTypeFilter || ch.Hooknum == nil || *ch.Hooknum != *hook || ch.Priority == nil || *ch.Priority != -200 || ch.Policy == nil || *ch.Policy != nftables.ChainPolicyAccept {
			return false
		}
		rules, err := c.GetRules(table, ch)
		if err != nil || len(rules) != 1 || !nftExternalDrop(rules[0].Exprs, key) {
			return false
		}
		seen[ch.Name] = true
	}
	return seen["input"] && seen["output"]
}

func nftExternalDrop(es []expr.Any, key expr.MetaKey) bool {
	if len(es) != 4 {
		return false
	}
	m, ok := es[0].(*expr.Meta)
	if !ok || m.SourceRegister || m.Key != key || m.Register == 0 {
		return false
	}
	cmp, ok := es[1].(*expr.Cmp)
	if !ok || cmp.Register != m.Register || cmp.Op != expr.CmpOpNeq || (len(cmp.Data) != 3 && len(cmp.Data) != 16) || !bytes.Equal(bytes.TrimRight(cmp.Data, "\x00"), []byte("lo")) {
		return false
	}
	if _, ok := es[2].(*expr.Counter); !ok {
		return false
	}
	v, ok := es[3].(*expr.Verdict)
	return ok && v.Kind == expr.VerdictDrop
}
