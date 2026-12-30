package mynet

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// SmartDNSQuality describes one bounded diagnostic sample. A successful
// control pair is not a claim that arbitrary answers are correct or unfiltered.
type SmartDNSQuality struct {
	Pool      string `json:"pool"`
	Endpoint  string `json:"endpoint"`
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
	Samples   int    `json:"samples"`
	CheckedAt int64  `json:"checked_at"`
}

var smartQualitySlots = make(chan struct{}, 4)

// ProbeSmartDNSQuality only probes endpoints present in the user projection.
// No customer query, wire cache, runtime health score, source alias or firewall
// exception is reused. The endpoint order is preserved for the local UI.
func ProbeSmartDNSQuality(ctx context.Context, p SmartDNSPlan) []SmartDNSQuality {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tr := smartDoHTransport("")
	defer tr.CloseIdleConnections()
	runtime := smartDNSRuntime{transports: map[string]*http.Transport{"": tr}}
	protected := map[string]bool{}
	for _, ip := range cleanDNSCleanupList() {
		protected[ip] = true
	}
	type job struct {
		idx int
		ep  string
	}
	results := make([]SmartDNSQuality, 0, 16)
	jobs := make([]job, 0, 16)
	for _, group := range []struct {
		pool string
		raw  []string
	}{{"local", p.Local}, {"trusted", p.Trusted}} {
		if len(group.raw) > 8 {
			results = append(results, SmartDNSQuality{Pool: group.pool, State: "unknown", Reason: "ENDPOINT_LIMIT"})
			continue
		}
		for _, raw := range group.raw {
			row := SmartDNSQuality{Pool: group.pool, State: "unknown"}
			ep, err := p.endpoint(raw, group.pool)
			ap, e := smartDNSAddr(raw)
			switch {
			case e == nil && ap.Port() == 53 && (protected[ap.Addr().String()] || strings.HasPrefix(ep, "https://")):
				row.Endpoint = ap.String()
				row.Reason = "PROTECTED_DNS_PATH"
			case err != nil:
				row.Reason = "INVALID_ENDPOINT"
			case smartMatches("example.com", p.PrivateDomains) || smartMatches("mynet-health.invalid", p.PrivateDomains):
				row.Endpoint = smartEndpointLabel(ep)
				row.Reason = "PRIVATE_PROBE_NAME"
			default:
				row.Endpoint = smartEndpointLabel(ep)
				jobs = append(jobs, job{len(results), ep})
			}
			results = append(results, row)
		}
	}
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			row := &results[j.idx]
			select {
			case smartQualitySlots <- struct{}{}:
				defer func() { <-smartQualitySlots }()
			case <-ctx.Done():
				row.Reason = "PROBE_CANCELLED"
				return
			}
			if ctx.Err() != nil {
				row.Reason = "PROBE_CANCELLED"
				return
			}
			step, stop := context.WithTimeout(ctx, 1800*time.Millisecond)
			defer stop()
			start := time.Now()
			defer func() {
				row.CheckedAt = time.Now().Unix()
				row.LatencyMS = max(int64(1), time.Since(start).Milliseconds())
			}()
			for i, name := range [...]string{"example.com", "mynet-health.invalid"} {
				q := buildDNSQueryMsg(name)
				a, err := runtime.exchange(step, j.ep, "", q, false)
				row.Samples++
				if err != nil {
					row.State, row.Reason = smartProbeFailure(ctx, step, err)
					return
				}
				if i == 0 && !smartPositiveControl(a) {
					row.State = "abnormal"
					row.Reason = "POSITIVE_MISMATCH"
					return
				}
				if i == 1 && !smartNegativeControl(a) {
					row.State = "abnormal"
					row.Reason = "NEGATIVE_MISMATCH"
					return
				}
			}
			row.State = "healthy"
		}()
	}
	wg.Wait()
	return results
}

// The step deadline closes the socket via context.AfterFunc. When that
// wins against the socket timer, Read returns net.ErrClosed, not a timeout.
// Preserve explicit parent cancellation and certificate verification errors.
func smartProbeFailure(parent, step context.Context, err error) (string, string) {
	var cert *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case parent.Err() != nil:
		return "unknown", "PROBE_CANCELLED"
	case errors.As(err, &cert):
		return "abnormal", "CERTIFICATE_MISMATCH"
	case errors.Is(step.Err(), context.DeadlineExceeded),
		errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return "unknown", "PROBE_TIMEOUT"
	default:
		return "unknown", "PROBE_FAILED"
	}
}
