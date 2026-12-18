//go:build !linux || !embed || openwrt

package localapi

import "net/http"

func serveManagedGUI(http.ResponseWriter, *http.Request, string) bool { return false }
