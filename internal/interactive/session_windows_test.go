package interactive

import (
	"golang.org/x/sys/windows"
	"testing"
)

func TestActiveShellSession(t *testing.T) {
	s := []windows.WTS_SESSION_INFO{{SessionID: 0}, {SessionID: 1, State: windows.WTSDisconnected}, {SessionID: 2, State: windows.WTSActive}, {SessionID: 3, State: windows.WTSActive}}
	for i := 0; i <= len(s); i++ {
		id, err := unique(s[:i])
		if (i == 3) != (err == nil) || err == nil && id != 2 {
			t.Fatal(i, id, err)
		}
	}
}
