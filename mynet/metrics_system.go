package mynet

import (
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// collectSystemMetrics 系统指标。实现按平台分支。
func collectSystemMetrics(m *Metrics) {
	m.Hostname, _ = os.Hostname()
	// InterfaceUp 跨平台，用标准库数，不必去解析 ip / ifconfig 的文本输出
	m.System.InterfaceUp = countUpInterfaces()

	m.System.DiskUsedPercent = diskUsedPercent("/")
	collectPlatformSystemMetrics(m)
}

// countUpInterfaces 数 up 状态的非 loopback 接口。
// 排除 loopback：它恒 up，算进去这个指标就永远「1 起步」，失去意义。
func countUpInterfaces() int {
	ifs, err := net.Interfaces()
	if err != nil {
		return 0
	}
	n := 0
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		n++
	}
	return n
}

// linuxCPUPercent 读两次 /proc/stat 求差。
//
// 单次读没有意义 —— 那里的 jiffies 是**自开机累计值**，必须两次采样才能得到
// 「这段时间的占用率」。间隔 200ms：再短噪声大，再长拖慢命令。
func linuxCPUPercent() float64 {
	return sampleCPU(readCPUJiffies)
}
func sampleCPU(read func() (cpuJiffies, bool)) float64 {
	a, ok := read()
	if !ok {
		return 0
	}
	time.Sleep(200 * time.Millisecond)
	b, ok := read()
	if !ok {
		return 0
	}
	if b.total <= a.total {
		return 0
	}
	total := b.total - a.total
	idle := b.idle - a.idle
	if idle > total {
		return 0
	}
	return round2(float64(total-idle) * 100 / float64(total))
}

type cpuJiffies struct{ total, idle uint64 }

// readCPUJiffies 读 /proc/stat 的汇总行 "cpu  user nice system idle iowait irq softirq steal …"。
// idle 口径 = idle + iowait（第 4、5 个字段），与 top 的算法一致。
func readCPUJiffies() (cpuJiffies, bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuJiffies{}, false
	}
	for _, line := range splitLines(string(b)) {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		f := strings.Fields(line)
		var j cpuJiffies
		for i, s := range f[1:] {
			v, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				continue
			}
			j.total += v
			if i == 3 || i == 4 { // idle, iowait
				j.idle += v
			}
		}
		return j, true
	}
	return cpuJiffies{}, false
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// uintAfterColon 取冒号后的第一段数字（"Pages active:   257583." → 257583）。
func uintAfterColon(line string) uint64 {
	i := strings.IndexByte(line, ':')
	if i < 0 {
		return 0
	}
	return leadingUint(strings.TrimSpace(line[i+1:]))
}

// leadingUint 取开头那段连续数字，遇到非数字即停。
func leadingUint(s string) uint64 {
	j := 0
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	if j == 0 {
		return 0
	}
	v, _ := strconv.ParseUint(s[:j], 10, 64)
	return v
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// collectVPNMetrics reads native WireGuard and GNB snapshots.
func collectVPNMetrics(m *Metrics) {
	if ms := probeWireGuard(); len(ms) > 0 {
		m.VPN = append(m.VPN, ms...)
	}
	if ms := probeGNB(); len(ms) > 0 {
		m.VPN = append(m.VPN, ms...)
	}
	if len(m.VPN) == 0 {
		m.Notes = append(m.Notes, "未发现活动 VPN 驱动")
	}
}
