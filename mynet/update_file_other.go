//go:build !linux

package mynet

import "os"

func identityFileID(f os.FileInfo) string { return f.Name() }
