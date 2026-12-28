package domain

import "testing"

func TestSmartGatewayIntent(t *testing.T) {
	g := DefaultGatewayIntent()
	auth := map[string]bool{"101": true, "102": true}
	g.Policies = append(g.Policies, GatewayAccessPolicy{ID: "shop", Scope: "all_external", Exit: GatewayExit{Mode: "fixed", NodeID: "101"}}, GatewayAccessPolicy{ID: "support", Scope: "only_list", Exit: GatewayExit{Mode: "fixed", NodeID: "102"}, Targets: []string{"shop.test", "203.0.113.0/24"}})
	g.Groups = []GatewayGroup{{GroupID: "us", Name: "美国店铺", PolicyRef: "shop"}}
	g.Assignments = []GatewayAssignment{{DeviceID: "d1", GroupID: "us", PolicyRef: "inherit"}, {DeviceID: "d2", GroupID: "us", PolicyRef: "support"}}
	if e := g.Validate(auth); e != nil {
		t.Fatal(e)
	}
	for id, want := range map[string]string{"d1": "shop", "d2": "support", "d3": "local"} {
		p, source := g.Policy(id)
		if p.ID != want {
			t.Fatal(id, source, p)
		}
	}
	g.Groups[0].PolicyRef = "local"
	if p, _ := g.Policy("d2"); p.ID != "support" {
		t.Fatal("lost override")
	}
	g.Assignments[1].PolicyRef = "inherit"
	if p, _ := g.Policy("d2"); p.ID != "local" {
		t.Fatal("stale membership")
	}
	delete(auth, "101")
	if g.Validate(auth) != ErrExitUnauthorized {
		t.Fatal("revoked exit")
	}
	auth["101"] = true
	g.Policies[4].Targets = []string{"shop.test; drop"}
	if g.Validate(auth) == nil {
		t.Fatal("unsafe target accepted")
	}
	g.Policies[4].Targets = []string{"0.0.0.0/0"}
	if g.Validate(auth) == nil {
		t.Fatal("zero prefix target accepted")
	}
	g.Policies[4].Targets = nil
	if g.Validate(auth) == nil {
		t.Fatal("empty list")
	}
	// Restore valid target and verify empty group + member removal + group deletion.
	g.Policies[4].Targets = []string{"shop.test"}
	g.Groups = append(g.Groups, GatewayGroup{GroupID: "empty", Name: "空组", PolicyRef: "shop"})
	if e := g.Validate(auth); e != nil {
		t.Fatalf("empty group rejected: %v", e)
	}
	// Remove d1 and d2 from group "us", then delete "us".
	g.Assignments[0].GroupID = ""
	g.Assignments[1].GroupID = ""
	g.Groups = g.Groups[1:]
	if e := g.Validate(auth); e != nil {
		t.Fatalf("group deletion after removing members failed: %v", e)
	}
	if p, src := g.Policy("d1"); p.ID != "local" || src != "default" {
		t.Fatalf("d1 after leaving group got %s %s", p.ID, src)
	}
}
