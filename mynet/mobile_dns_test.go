package mynet

import (
	"testing"
	"time"
)

func TestMobileDirectCache(t *testing.T) {
	ResetMobileDNS()
	defer ResetMobileDNS()
	s := mobileDirect.Load()
	s.rules.domestic = []string{"mock"}
	calls := 0
	s.forward = func(_ string, q []byte, _ time.Duration) ([]byte, error) {
		calls++
		return buildTestDNSAnswerWithTTL(q, "192.0.2.1", 60), nil
	}
	q := buildTestDNSQuery("test.example")
	for i := byte(1); i <= 2; i++ {
		q[0] = i
		a, err := QueryMobileDirect(q)
		if err != nil || a[0] != i {
			t.Fatal("transaction mismatch")
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	if _, err := QueryMobileDirect(nil); err == nil {
		t.Fatal("bad input")
	}
}
