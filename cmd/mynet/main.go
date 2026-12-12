package main

import (
	"fmt"
	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"os"

	mynet "github.com/mynet-club/mynet_agent/mynet"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "upgrade-apply" {
		if err := upgrade.ApplyAgent(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(mynet.Run(os.Args[1:]))
}
