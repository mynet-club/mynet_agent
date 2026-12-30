package mynet

import (
	"github.com/mynet-club/mynet_agent/shared/domain"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlineProjectionIntentPreservesIdentity(t *testing.T) {
	dir := t.TempDir()
	g := &domain.GnbIntent{Identity: domain.GnbIdentity{NodeID: "17", PrivateKey: strings.Repeat("0", 128), PublicKey: strings.Repeat("a", 64)}}
	if first, err := onlineProjectionIntent(dir, g); err != nil || first != g {
		t.Fatal("initial projection", err)
	}
	sec := filepath.Join(dir, "security")
	if err := os.Mkdir(sec, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sec, "17.private"), make([]byte, 128), 0000); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sec, "17.public"), []byte(g.Identity.PublicKey), 0600); err != nil {
		t.Fatal(err)
	}
	next, err := onlineProjectionIntent(dir, g)
	if err != nil || next.Identity.PrivateKey != "" || next.Identity.PublicKey != "" || g.Identity.PrivateKey == "" || g.Identity.PublicKey == "" {
		t.Fatal("identity would be rewritten or source altered", err)
	}
	g.Identity.PublicKey = strings.Repeat("b", 64)
	if _, err = onlineProjectionIntent(dir, g); err == nil {
		t.Fatal("accepted identity conflict")
	}
}
