package mynet

import (
	"fmt"
	"os"
	"syscall"
)

func identityFileID(f os.FileInfo) string {
	v := f.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", v.Dev, v.Ino)
}
