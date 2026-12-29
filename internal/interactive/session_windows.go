package interactive

import (
	"errors"
	"golang.org/x/sys/windows"
	"unsafe"
)

func unique(sessions []windows.WTS_SESSION_INFO) (uint32, error) {
	var id uint32
	for _, s := range sessions {
		if s.SessionID == 0 || s.State != windows.WTSActive {
			continue
		}
		if id != 0 {
			return 0, errors.New("multiple active sessions")
		}
		id = s.SessionID
	}
	if id == 0 {
		return 0, errors.New("no active session")
	}
	return id, nil
}

// Active refuses to guess which user should receive an approval prompt.
func Active() (uint32, error) {
	var list *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &list, &count); err != nil {
		return 0, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(list)))
	return unique(unsafe.Slice(list, count))
}
