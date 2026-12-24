package utils

import "os"

// PinMode detects atomic replacement even when the active node returns to
// its original value. A missing file is allowed only while it stays absent.
func PinMode() func() bool {
	path := ModeFilePath()
	initial, err := os.Stat(path)
	return func() bool {
		now, e := os.Stat(path)
		if err != nil {
			return os.IsNotExist(err) && os.IsNotExist(e)
		}
		return e == nil && os.SameFile(initial, now) && initial.ModTime() == now.ModTime() && initial.Size() == now.Size()
	}
}
