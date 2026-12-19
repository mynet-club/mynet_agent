//go:build !(linux || darwin || windows) || !embed || openwrt

package localapi

import "net/http"

func hasManagedGUI() bool { return false }

func serveManagedGUI(http.ResponseWriter, *http.Request, string) bool { return false }
