package embedded

import (
	"context"
	"os"
	"testing"

	"github.com/mynet-club/mynet_agent/mynet/keys"
	"github.com/mynet-club/mynet_agent/shared/config" // GUARD-OK Test-only CLI mode fixture in t.TempDir, excluded from daemon binaries.
	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Use the same mode store as the CLI. No driver, production credentials or
// network access are required to test session and late statistics isolation.
func TestModeStoreSessionIsolation(t *testing.T) {
	home := testHome(t, "42", "t1")
	store := config.Store{Root: home}
	for _, tenant := range []string{"t1", "t2"} {
		if err := store.SaveOnlineProfile(&domain.OnlineProfile{TenantID: tenant, NodeID: "42", Driver: domain.DriverTypeGNB}); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := utils.NodeRuntimePath(utils.NodeFormOnline, "43")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	priv, pub, alg, err := keys.GenerateNodeKeys("gnb")
	if err != nil {
		t.Fatal(err)
	}
	if err = keys.WriteNodeKeys(dir, priv, pub, alg, "43", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); err != nil {
		t.Fatal(err)
	}
	var r Runtime
	if err = r.Start(Config{Shared: func() (SharedState, error) { return SharedState{Passive: true}, nil }, Apply: func() error { t.Error("unexpected apply"); return nil }}); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	var generations []uint64
	for _, target := range []struct{ account, tenant, node string }{
		{"a", "t1", "42"}, {"a", "t1", "43"}, {"b", "t1", "43"}, {"b", "t2", "42"}, {"a", "t1", "42"},
	} {
		gen, err := r.ChangeGeneration(func() error {
			if _, err := store.UseOnline(target.tenant, target.node); err != nil {
				return err
			}
			return creds.SaveCredential(&creds.Credential{UserID: target.account, TenantID: target.tenant, Token: "fixture"})
		})
		if err != nil || gen == 0 {
			t.Fatal("switch failed", err)
		}
		for _, old := range generations {
			r.UpdateVPN(old, VPNStats{Running: true, RxBytes: 999})
			if _, _, _, err := r.SyncGeneration(context.Background(), old, true); err != ErrInactive {
				t.Fatal("late sync accepted", old)
			}
		}
		st := r.Status()
		if st.Generation != gen || st.Account != target.account || st.Tenant != target.tenant || st.Node != target.node || st.VPN != (VPNStats{}) || st.BundleRevision != 0 || st.HeartbeatOK || st.Connected {
			t.Fatal("scope or stats leaked")
		}
		r.UpdateVPN(gen, VPNStats{Running: true, RxBytes: 1})
		if r.Status().VPN.RxBytes != 1 {
			t.Fatal("active stats rejected")
		}
		t.Logf("%v gen=%d rejected generations=%d", target, gen, len(generations))
		generations = append(generations, gen)
	}
}
