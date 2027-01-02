package utils

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const installerHint = "installer-gateway.txt"

var installerSuffix = regexp.MustCompile(`(?i)^[^@]+@([a-z0-9.-]+)(?: (?:\([0-9]+\)|[0-9]+))?\.(?:exe|pkg)$`)
var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func installerDomain(name string) string {
	m := installerSuffix.FindStringSubmatch(name)
	if m == nil {
		return ""
	}
	return suggestionDomain(m[1])
}

func suggestionDomain(raw string) string {
	if len(raw) > 253 || strings.ContainsAny(raw, "/\\") {
		return ""
	}
	host := strings.ToLower(raw)
	labels := strings.Split(host, ".")
	if len(labels) < 2 || labels[len(labels)-1] == "" || labels[len(labels)-1][0] < 'a' {
		return ""
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return ""
		}
	}
	return host
}

// SeedDesktopGateways is only for native installers. A filename is a UI
// suggestion, never a network destination or an override for a saved gateway.
func SeedDesktopGateways(dir, name string, body []byte, gateways string) error {
	legacy, err := os.ReadFile(filepath.Join(dir, "agent.json"))
	if err == nil {
		var cfg struct {
			Gateway string `json:"gateway"`
		}
		if json.Unmarshal(legacy, &cfg) != nil || strings.TrimSpace(cfg.Gateway) != "" {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	err = createSeed(filepath.Join(dir, "gateways.json"), body)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil || gateways != DefaultGateway || os.Getenv("MYNET_GATEWAYS") != "" || legacy != nil {
		return err
	}
	if host := installerDomain(name); host != "" && host != "gw.mynet.club" {
		// A missing optional hint must not prevent service installation.
		_ = createSeed(filepath.Join(dir, installerHint), []byte(host))
	}
	return nil
}

func createSeed(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
