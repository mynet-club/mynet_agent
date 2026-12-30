package utils

import (
	"os"
	"path/filepath"
	"runtime"
)

// WriteProxyConfig publishes one complete private file. Independent writers
// must never reuse a temporary path. Persist Linux gateway renames on flash.
func WriteProxyConfig(path string, raw []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".proxy-config-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err == nil && runtime.GOOS == "linux" {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil || runtime.GOOS != "linux" {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
