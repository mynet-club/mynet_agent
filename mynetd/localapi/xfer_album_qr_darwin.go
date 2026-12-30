//go:build mynet_xfer && cgo && darwin && !ios

package localapi

import "github.com/skip2/go-qrcode"

func init() {
	albumQR = func(value string) ([]byte, error) { return qrcode.Encode(value, qrcode.Medium, 512) }
}
