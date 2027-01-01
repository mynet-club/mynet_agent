//go:build mynet_xfer && cgo && darwin && !ios

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("mynet-xfer-panel")
		fmt.Println("build:", utils.ReleaseBuild)
		return
	}
	if os.Geteuid() == 0 {
		log.Fatal("请以普通用户运行")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Print("MyNet 文件快传与相册备份 http://127.0.0.1:54194/api/v1/xfer/open")
	if err := localapi.RunTransferPanel(ctx); err != nil {
		log.Fatal(err)
	}
}
