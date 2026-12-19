package upgradeprotocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// A short-lived credential for local, confirmed updates only. Never send the
// operator bearer (which also grants rollback) to the browser.
func BrowserGrant(secret string, now time.Time) string {
	if len(secret) < 32 {
		return ""
	}
	return browserGrantUntil(secret, now.Add(10*time.Minute).Unix())
}

func browserGrantUntil(secret string, expires int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "mynet/local-upgrade/run/v1/%d", expires)
	return fmt.Sprintf("%d-%s", expires, base32.StdEncoding.EncodeToString(mac.Sum(nil)[:10]))
}

func ValidBrowserGrant(secret, grant string, now time.Time) bool {
	exp, _, ok := strings.Cut(grant, "-")
	end, err := strconv.ParseInt(exp, 10, 64)
	if !ok || err != nil || end <= now.Unix() || end > now.Add(10*time.Minute).Unix() || len(secret) < 32 {
		return false
	}
	return hmac.Equal([]byte(grant), []byte(browserGrantUntil(secret, end)))
}
