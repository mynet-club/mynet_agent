//go:build mynet_xfer && cgo && darwin && !ios

package localapi

import (
	"strings"
	"testing"
	"time"
)

func TestXferAlbumOffer(t *testing.T) {
	x := xferService{companion: &desktopTransferClient{}, identity: xferIdentity{Node: "desktop", Cert: strings.Repeat("a", 64)}}
	p := photoDestination{"ios", strings.Repeat("b", 64)}
	offer := func() string {
		v, e := x.offer(p, strings.Repeat("e", 64))
		if e != nil || len(v.(string)) < 128 {
			t.Fatal("missing QR")
		}
		return x.offerPending.code
	}
	a := offer()
	if _, e := x.consume("wrong"); e == nil {
		t.Fatal("wrong code")
	}
	if _, e := x.consume(a); e == nil {
		t.Fatal("replayed")
	}
	b := offer()
	x.offerPending.expires = time.Now().Add(-time.Minute)
	if _, e := x.consume(b); e == nil {
		t.Fatal("expired")
	}
	c := offer()
	if sender, e := x.consume(c); e != nil || sender != p {
		t.Fatal("pair")
	}
	if _, e := x.consume(c); e == nil {
		t.Fatal("replayed")
	}
}
