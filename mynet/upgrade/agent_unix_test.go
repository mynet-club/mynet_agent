//go:build !windows

package upgrade

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestApplyPlistRunsOnce(t *testing.T) {
	stage := "/opt/mynet/bin/.mynet-apply-1234"
	args := []string{stage + "/executor", "upgrade-apply", "/tmp/home & <test>/state"}
	raw := applyPlist(stage, args)
	var doc struct {
		Args  []string `xml:"dict>array>string"`
		Label string   `xml:"dict>string"`
	}
	if err := xml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Label != "club.mynet.mynet-apply-1234" || strings.Join(doc.Args, "\n") != strings.Join(args, "\n") || !strings.Contains(raw, "<key>RunAtLoad</key><true/><key>KeepAlive</key><false/>") {
		t.Fatal(raw)
	}
}
