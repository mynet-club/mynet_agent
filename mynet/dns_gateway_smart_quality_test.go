package mynet

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
)

func TestSmartDNSQualityExplicitOnly(t *testing.T) {
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	p := smartFixture()
	p.Local = nil
	p.Trusted = nil
	p.PrivateUpstreams = []string{"127.0.0.1:5335"}
	if got := ProbeSmartDNSQuality(context.Background(), p); len(got) != 0 {
		t.Fatal(got)
	}
	p.Local = []string{"8.8.8.8:53", "127.0.0.1:15353"}
	p.Trusted = []string{"1.1.1.1", "https://user:pass@bad.invalid/dns-query"}
	got := ProbeSmartDNSQuality(context.Background(), p)
	if len(got) != 4 {
		t.Fatal(got)
	}
	for i, v := range got {
		if v.State != "unknown" || v.Samples != 0 || v.CheckedAt != 0 {
			t.Fatal(v)
		}
		if i%2 == 0 && v.Reason != "PROTECTED_DNS_PATH" {
			t.Fatal(v)
		}
		if i%2 == 1 && (v.Reason != "INVALID_ENDPOINT" || v.Endpoint != "") {
			t.Fatal(v)
		}
	}
}

func TestSmartDNSQualityControlPair(t *testing.T) {
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	c := viewSocket(t)
	var hits atomic.Int32
	var altered atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, peer, e := c.ReadFromUDP(buf)
			if e != nil {
				return
			}
			q := buf[:n]
			name, e := parseDNSQuestion(q)
			if e != nil || name != "example.com" && name != "mynet-health.invalid" {
				t.Error("unexpected diagnostic query")
				return
			}
			hits.Add(1)
			a := buildTestDNSAnswerA(q, []string{"192.0.2.53"}, 30)
			if name == "mynet-health.invalid" && !altered.Load() {
				a = a[:n]
				binary.BigEndian.PutUint16(a[6:], 0)
				a[3] = 0x83
			}
			if _, e = c.WriteToUDP(a, peer); e != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { c.Close(); <-done })
	p := smartFixture()
	p.Local = []string{c.LocalAddr().String()}
	p.Trusted = nil
	rows := ProbeSmartDNSQuality(context.Background(), p)
	if len(rows) != 1 || rows[0].State != "healthy" || rows[0].Samples != 2 || rows[0].LatencyMS < 1 || hits.Load() != 2 {
		t.Fatal(rows)
	}
	altered.Store(true)
	rows = ProbeSmartDNSQuality(context.Background(), p)
	if rows[0].State != "abnormal" || rows[0].Reason != "NEGATIVE_MISMATCH" || hits.Load() != 4 {
		t.Fatal(rows)
	}
	p.PrivateDomains = []string{"example.com"}
	rows = ProbeSmartDNSQuality(context.Background(), p)
	if rows[0].Reason != "PRIVATE_PROBE_NAME" || hits.Load() != 4 {
		t.Fatal(rows)
	}
	p.PrivateDomains = nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows = ProbeSmartDNSQuality(ctx, p)
	if rows[0].Samples != 0 || rows[0].State != "unknown" || hits.Load() != 4 {
		t.Fatal(rows)
	}
}

func TestSmartDNSQualityTimeout(t *testing.T) {
	t.Setenv("MYNET_CONFIG_HOME", t.TempDir())
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	p := smartFixture()
	p.Trusted = nil
	p.Local = []string{c.LocalAddr().String()}
	got := ProbeSmartDNSQuality(context.Background(), p)
	if len(got) != 1 || got[0].State != "unknown" || got[0].Reason != "PROBE_TIMEOUT" || got[0].Samples != 1 {
		t.Fatal(got)
	}
}

func TestSmartDNSQualityDeadlineSocketClose(t *testing.T) {
	live := context.Background()
	expired, cancelTimer := context.WithTimeout(live, 0)
	defer cancelTimer()
	cancelled, cancel := context.WithCancel(live)
	cancel()
	for _, tc := range []struct {
		parent, step context.Context
		want         string
	}{
		{live, expired, "PROBE_TIMEOUT"},
		{live, live, "PROBE_FAILED"},
		{cancelled, expired, "PROBE_CANCELLED"},
	} {
		state, reason := smartProbeFailure(tc.parent, tc.step, &net.OpError{Op: "read", Net: "udp", Err: net.ErrClosed})
		if state != "unknown" || reason != tc.want {
			t.Fatalf("got %s/%s, want unknown/%s", state, reason, tc.want)
		}
	}
}
