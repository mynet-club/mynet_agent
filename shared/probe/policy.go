// Package probe defines the local, atomic control file consumed by the GNB plugin.
package probe

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const MaxPairs = 1024
const Header = "X-MyNet-Probe-Policy"
const SyncHeader = "X-MyNet-Probe-Sync-Ready"
const SyncPath = "/api/v1/node/probe-sync"
const Changed = "probe_changed"

type Pair struct {
	A, B   uint64
	Ticket uint64 `json:"ticket,omitempty"`
}
type Policy struct {
	Until int64  `json:"until"`
	Pairs []Pair `json:"pairs"`
}

func (p Policy) Write(path string, self uint64, now time.Time) error {
	if len(p.Pairs) > MaxPairs || p.Until <= now.Unix() || p.Until > now.Unix()+45 {
		return fmt.Errorf("invalid probe lease")
	}
	var b bytes.Buffer
	version := "probe-v1"
	for _, x := range p.Pairs {
		if x.Ticket != 0 {
			version = "probe-v2"
			break
		}
	}
	fmt.Fprintf(&b, "%s %d %d\n", version, p.Until, len(p.Pairs))
	for _, x := range p.Pairs {
		if x.A == 0 || x.B == 0 || x.A == x.B || self != 0 && self != x.A && self != x.B {
			return fmt.Errorf("invalid probe pair")
		}
		if version == "probe-v2" {
			fmt.Fprintf(&b, "%d %d %d\n", x.A, x.B, x.Ticket)
		} else {
			fmt.Fprintf(&b, "%d %d\n", x.A, x.B)
		}
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".probe-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b.Bytes())
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
