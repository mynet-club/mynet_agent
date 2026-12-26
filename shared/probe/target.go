package probe

import "regexp"

const TargetHeader = "X-MyNet-Probe-Host"

// The TLS relay may be customer-operated. It cannot direct native UDP
// to an arbitrary host, port, URL, or numeric address.
var targetPattern = regexp.MustCompile(`^probe(-[a-z0-9]([a-z0-9-]{0,55}[a-z0-9])?)?\.mynet\.club$`)

func ValidTarget(host string) bool { return targetPattern.MatchString(host) }
