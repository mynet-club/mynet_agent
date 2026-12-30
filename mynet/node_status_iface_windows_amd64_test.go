package mynet

import (
	"golang.org/x/sys/windows"
	"unsafe"
)

// Windows SDK netioapi.h MIB_IF_ROW2 (x64). 数组长度不符时交叉编译测试即失败。
var (
	_ [1352]byte = [unsafe.Sizeof(windows.MibIfRow2{})]byte{}
	_ [8]byte    = [unsafe.Alignof(windows.MibIfRow2{})]byte{}
	_ [28]byte   = [unsafe.Offsetof(windows.MibIfRow2{}.Alias)]byte{}
	_ [1124]byte = [unsafe.Offsetof(windows.MibIfRow2{}.Mtu)]byte{}
	_ [1208]byte = [unsafe.Offsetof(windows.MibIfRow2{}.InOctets)]byte{}
	_ [1280]byte = [unsafe.Offsetof(windows.MibIfRow2{}.OutOctets)]byte{}
)
