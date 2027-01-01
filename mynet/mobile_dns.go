package mynet

import (
	"encoding/binary"
	"errors"
	"sync/atomic"
)

// Host code has already classified these questions as direct. Do not start a
// desktop listener, install routes or pass tunnel-only questions to this pool.
var mobileDirect atomic.Pointer[dnsHookServer]

func ResetMobileDNS() {
	mobileDirect.Store(&dnsHookServer{
		rules: &dnsHookRules{domestic: []string{"223.5.5.5", "119.29.29.29"}},
		cache: newDNSRespCache(), forward: forwardDNSQuery,
	})
}

func QueryMobileDirect(q []byte) ([]byte, error) {
	if len(q) < 17 || q[2]&0xf8 != 0 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		return nil, errors.New("invalid DNS question")
	}
	s := mobileDirect.Load()
	if s == nil {
		ResetMobileDNS()
		s = mobileDirect.Load()
	}
	a := s.answer(q)
	if len(a) < 12 {
		return nil, errors.New("missing DNS answer")
	}
	return a, nil
}
