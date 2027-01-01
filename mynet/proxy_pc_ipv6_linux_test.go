package mynet

import (
	"os"
	"testing"

	"github.com/google/nftables/expr"
)

func TestNativeNFTGuard(t *testing.T) {
	e := []expr.Any{&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, &expr.Cmp{Register: 1, Op: expr.CmpOpNeq, Data: []byte("lo\x00")}, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop}}
	if !nftExternalDrop(e, expr.MetaKeyIIFNAME) || nftExternalDrop(e, expr.MetaKeyOIFNAME) {
		t.Fatal("direction")
	}
	e[3] = &expr.Verdict{Kind: expr.VerdictAccept}
	if nftExternalDrop(e, expr.MetaKeyIIFNAME) {
		t.Fatal("accepted permissive rule")
	}
}

func TestNativeNFTNamespace(t *testing.T) {
	if os.Getenv("MYNET_TEST_NFT_NS") == "" {
		t.Skip("requires isolated network namespace with fixture")
	}
	if !nftIPv6Ready() {
		t.Fatal("expected existing IPv6 guard")
	}
}
