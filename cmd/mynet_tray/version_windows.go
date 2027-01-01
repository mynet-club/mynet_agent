package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// A windowsgui executable has no console by default. Preserve piped stdout.
func prepareVersionOutput() {
	if _, err := os.Stdout.Stat(); err == nil {
		return
	}
	attach := windows.NewLazySystemDLL("kernel32.dll").NewProc("AttachConsole")
	if ok, _, _ := attach.Call(0xffffffff); ok != 0 {
		if console, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = console
		}
	}
}
