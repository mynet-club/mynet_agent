package proxysync

import (
	"github.com/mynet-club/mynet_agent/shared/domain"
	"reflect"
	"testing"
)

func TestMultiExitProjectionRoundTrip(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_DATA_HOME", "")
	exits := []domain.ProxyExit{
		{NodeID: "5", Order: 2, Weight: 10, Enabled: true},
		{NodeID: "1", Order: 0, Weight: 70, Via: "10.1.2.3", Enabled: true},
		{NodeID: "3", Order: 0, Weight: 10, Enabled: true},
		{NodeID: "2", Order: 0, Weight: 20, Enabled: true},
		{NodeID: "4", Order: 1, Weight: 10, Enabled: true},
		{NodeID: "6", Order: 2, Weight: 30, Enabled: false},
	}
	sync := func(rows []domain.ProxyExit) *domain.PluginProxyConfig {
		t.Helper()
		if err := SyncPluginProxyFromPolicy(&domain.ProxyPolicy{Enabled: true, Role: "client", Exits: rows}); err != nil {
			t.Fatal(err)
		}
		p, err := LoadPluginProxyConfig()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, p := range []*domain.PluginProxyConfig{sync(exits), sync(nil)} {
		if !reflect.DeepEqual(p.Exits, exits) {
			t.Fatal(p.Exits)
		}
		active := p.EffectiveExits()
		if len(active) != 5 {
			t.Fatal(active)
		}
		for i, id := range []string{"1", "2", "3", "4", "5"} {
			if active[i].NodeID != id {
				t.Fatal(active)
			}
		}
	}
	if p := sync([]domain.ProxyExit{}); len(p.Exits) != 0 || p.MaxExits != 0 {
		t.Fatal(p)
	}
}

func TestLegacyGatewayCapOnReplay(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	t.Setenv("MYNET_CONFIG_HOME", "")
	base, store, err := activePluginBase()
	if err != nil {
		t.Fatal(err)
	}
	cfg := domain.NewPluginProxy()
	pp, err := domain.DecodePluginProxy(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	pp.MaxExits = 1
	pp.Exits = []domain.ProxyExit{{NodeID: "2", Enabled: true, Weight: 15}, {NodeID: "3", Enabled: true, Weight: 20}}
	cfg.Config, err = domain.EncodePluginProxyBody(pp)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SavePlugin(base, &cfg); err != nil {
		t.Fatal(err)
	}
	if err = SyncPluginProxyFromPolicy(&domain.ProxyPolicy{Enabled: true, Role: "client", Exits: pp.Exits}); err != nil {
		t.Fatal(err)
	}
	next, err := LoadPluginProxyConfig()
	if err != nil || next.MaxExits != 1 || !reflect.DeepEqual(next.EffectiveExits(), pp.EffectiveExits()) {
		t.Fatal(next, err)
	}
}
