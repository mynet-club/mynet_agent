package main

import (
	"context"
	"errors"
	"github.com/mynet-club/mynet_agent/internal/interactive"
	"golang.org/x/sys/windows"
	"unsafe"
)

func confirmDesktopUpdate(ctx context.Context, message string) error {
	title, _ := windows.UTF16FromString("MyNet Desktop")
	body, err := windows.UTF16FromString(message)
	if err != nil {
		return err
	}
	id, err := interactive.Active()
	if err != nil {
		return err
	}
	var result uint32
	send := windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSSendMessageW")
	ok, _, _ := send.Call(0, uintptr(id), uintptr(unsafe.Pointer(&title[0])), uintptr(2*(len(title)-1)), uintptr(unsafe.Pointer(&body[0])), uintptr(2*(len(body)-1)), 0x124, 75, uintptr(unsafe.Pointer(&result)), 1)
	if ok == 0 || result != 6 {
		return errors.New("update not approved")
	}
	return ctx.Err()
}
