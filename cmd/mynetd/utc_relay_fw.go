package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
)

const openwrtUTCRelayFWRule = "mynet_utc_relay"

type fwRunner func(name string, args ...string) error

func defaultFWRunner(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

func isOpenWrtHost() bool {
	if _, err := os.Stat("/etc/openwrt_release"); err != nil {
		return false
	}
	_, err := exec.LookPath("uci")
	return err == nil
}

// syncOpenWrtUTCRelayFirewall 在 OpenWrt 上自动维护 fw4 放行规则（wan -> 19447/tcp），
// 关闭个人中转时自动回收。非 OpenWrt 平台静默跳过并返回 managed=false。
func syncOpenWrtUTCRelayFirewall(enabled bool, port uint16, isOpenWrt func() bool, run fwRunner) (bool, error) {
	if isOpenWrt == nil {
		isOpenWrt = isOpenWrtHost
	}
	if !isOpenWrt() {
		return false, nil
	}
	if run == nil {
		run = defaultFWRunner
	}
	if port == 0 {
		port = 19447
	}
	if !enabled {
		_ = run("uci", "-q", "delete", "firewall."+openwrtUTCRelayFWRule)
		if err := run("uci", "commit", "firewall"); err != nil {
			return false, fmt.Errorf("uci commit firewall: %w", err)
		}
		if err := run("/etc/init.d/firewall", "reload"); err != nil {
			return false, fmt.Errorf("firewall reload: %w", err)
		}
		return false, nil
	}

	portStr := strconv.Itoa(int(port))
	cmds := [][]string{
		{"uci", "set", "firewall." + openwrtUTCRelayFWRule + "=rule"},
		{"uci", "set", "firewall." + openwrtUTCRelayFWRule + ".name=MyNet-UTC-Personal-Relay"},
		{"uci", "set", "firewall." + openwrtUTCRelayFWRule + ".src=wan"},
		{"uci", "set", "firewall." + openwrtUTCRelayFWRule + ".proto=tcp"},
		{"uci", "set", "firewall." + openwrtUTCRelayFWRule + ".dest_port=" + portStr},
		{"uci", "set", "firewall." + openwrtUTCRelayFWRule + ".target=ACCEPT"},
		{"uci", "set", "firewall." + openwrtUTCRelayFWRule + ".enabled=1"},
		{"uci", "commit", "firewall"},
		{"/etc/init.d/firewall", "reload"},
	}
	for _, c := range cmds {
		if err := run(c[0], c[1:]...); err != nil {
			return false, fmt.Errorf("%s %v: %w", c[0], c[1:], err)
		}
	}
	return true, nil
}
