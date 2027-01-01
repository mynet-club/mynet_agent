package utils

import "testing"

func TestWindowsGnbArguments(t *testing.T) {
	p, ok := windowsGnbProc(10, `"C:\Program Files\MyNet\gnb.exe" -c "C:\My Net\节点 A" -P`)
	if !ok || p.ConfDir != `C:\My Net\节点 A` || !p.Index || p.PID != 10 {
		t.Fatal("quoted paths")
	}
	if _, ok := windowsGnbProc(10, `other.exe -c C:\gnb.exe`); ok {
		t.Fatal("wrong executable")
	}
}
