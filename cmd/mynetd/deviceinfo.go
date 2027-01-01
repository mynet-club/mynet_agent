package main

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared"
	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// buildStartupDeviceInfo 从 system.json、本机真实网卡与运行时元数据汇总开机 deviceinfo 载荷。
//
// 仅在开机上报一次（0 次额外外部子进程执行，保持 mynetd 轻量原则）：
//   - 系统/硬件：os_name, os_version, kernel_version, system_arch, cpu_arch, cpu_cores, cpu_model, memory_total_mb, nic_count
//   - 网络：local_ips（非回环、非虚拟隧道口的真实网卡 IPv4）
//   - 运行时版本：mynetd_version, mynetd_commit, gnb_version（直接读 gnb 二进制内嵌横幅）
func buildStartupDeviceInfo(snap *shared.SystemSnapshot) map[string]any {
	p := map[string]any{
		"collected_at": time.Now().UTC().Format(time.RFC3339),
	}
	if mid := creds.MachineID(); mid != "" {
		p["machine_id"] = mid
	}

	// A registered PHY proves radio capability even when the uplink is wired.
	// Missing drivers or hidden sysfs do not prove a wired-only device.
	if runtime.GOOS == "linux" {
		if radios, err := os.ReadDir("/sys/class/ieee80211"); err == nil && len(radios) > 0 {
			p["wifi_capable"] = true
		}
	}

	// 1. OS / Kernel / Arch / NICs
	if snap != nil {
		if snap.Distribution != "" {
			p["os_name"] = snap.Distribution
		} else if snap.OS != "" {
			p["os_name"] = snap.OS
		}
		if snap.Kernel != "" {
			p["kernel_version"] = snap.Kernel
		}
		if snap.Architecture != "" {
			p["system_arch"] = snap.Architecture
			p["cpu_arch"] = snap.Architecture
		}
		if n := len(snap.Interfaces); n > 0 {
			p["nic_count"] = n
		}
		if snap.Detail != nil {
			if v := rawStringField(snap.Detail, "os_version"); v != "" {
				p["os_version"] = v
			}
			if v := rawStringField(snap.Detail, "cpu_model"); v != "" {
				p["cpu_model"] = v
			}
		}
	}

	if _, ok := p["os_name"]; !ok {
		p["os_name"] = runtime.GOOS
	}
	if _, ok := p["os_version"]; !ok {
		if ver := readOSVersionFromRelease(); ver != "" {
			p["os_version"] = ver
		}
	}
	if _, ok := p["system_arch"]; !ok {
		p["system_arch"] = runtime.GOARCH
	}
	if _, ok := p["cpu_arch"]; !ok {
		p["cpu_arch"] = runtime.GOARCH
	}
	if cores := runtime.NumCPU(); cores > 0 {
		p["cpu_cores"] = cores
		p["cpu_threads"] = cores
	}
	if _, ok := p["cpu_model"]; !ok {
		if model := readHostCPUModel(); model != "" {
			p["cpu_model"] = model
		}
	}
	if memMB := readHostMemoryTotalMB(); memMB > 0 {
		p["memory_total_mb"] = memMB
	}

	// 只报告可读的 IPv4 转发实测值。节点角色不代表系统已开启转发。
	if forwarding, ok := hostIPv4Forwarding(); ok {
		p["ip_forwarding"] = forwarding
	}
	if runtime.GOOS == "linux" {
		if vendor, err := os.ReadFile("/sys/class/dmi/id/sys_vendor"); err == nil {
			if platform := knownVirtualPlatform(string(vendor)); platform != "" {
				p["virtualization"] = platform
			}
		}
	}
	// 2. 本机局域网 IP
	if ips := collectLocalNonLoopbackIPs(); len(ips) > 0 {
		p["local_ips"] = ips
	}

	// 3. mynetd / gnb 版本与 commit
	commit := strings.TrimSpace(utils.GitCommit)
	if commit == "" || commit == "unknown" {
		commit = extractCommitFromVersion(utils.AppVersion)
	}
	if commit == "" {
		commit = readVCSCommit()
	}
	ver := strings.TrimSpace(utils.AppVersion)
	if (ver == "" || ver == "dev") && commit != "" {
		ver = "v0.0.0-" + commit
	}
	if ver != "" {
		p["mynetd_version"] = ver
	}
	if commit != "" {
		p["mynetd_commit"] = commit
	}
	if gnbVer := discoverGnbVersion(); gnbVer != "" {
		p["gnb_version"] = gnbVer
	}

	return p
}

// readVCSCommit 从 Go 1.18+ 内嵌的 BuildInfo 自动提取 git short commit（即使未传 -ldflags 也有效）。
func readVCSCommit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info == nil {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 7 {
			return s.Value[:7]
		}
	}
	return ""
}

func rawStringField(m map[string]json.RawMessage, key string) string {
	raw, ok := m[key]
	if !ok || len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

// extractCommitFromVersion 当 GitCommit 未通过 ldflags 单独注入时，从类似 v0.0.0-cfb3b71 或 v0.1.0-3-gcfb3b71 中兜底提取短 commit。
func extractCommitFromVersion(ver string) string {
	v := strings.TrimSpace(strings.TrimSuffix(ver, "-dirty"))
	if v == "" {
		return ""
	}
	parts := strings.Split(v, "-")
	if len(parts) < 2 {
		return ""
	}
	last := strings.TrimPrefix(parts[len(parts)-1], "g")
	if len(last) >= 7 && len(last) <= 12 && isHexString(last) {
		return last
	}
	return ""
}

func isHexString(s string) bool {
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

// discoverGnbVersion 按标准目录探测 gnb 二进制并读取内嵌版本横幅（0 次子进程 exec）。
func discoverGnbVersion() string {
	name := utils.ExeName("gnb")
	var candidates []string
	if home := strings.TrimSpace(os.Getenv("MYNET_HOME")); home != "" {
		candidates = append(candidates, filepath.Join(home, "bin", name))
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), name))
	}
	if p, err := exec.LookPath(name); err == nil {
		candidates = append(candidates, p)
	}
	seen := make(map[string]struct{})
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if _, ok := seen[cand]; ok {
			continue
		}
		seen[cand] = struct{}{}
		if v := strings.TrimSpace(utils.GnbSuiteVersion(cand)); v != "" {
			return v
		}
	}
	return ""
}

func readOSVersionFromRelease() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "VERSION_ID=") {
			return strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"'`)
		}
	}
	return ""
}

func readLinuxCPUModel() string {
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "model name") || strings.HasPrefix(line, "Model") || strings.HasPrefix(line, "system type") {
			if idx := strings.IndexByte(line, ':'); idx >= 0 {
				v := strings.TrimSpace(line[idx+1:])
				if v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func readLinuxMemoryTotalMB() int {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.Atoi(fields[1]); err == nil && kb > 0 {
					return kb / 1024
				}
			}
			break
		}
	}
	return 0
}

// Only send recognized platform names. Do not report machine identifiers.
func knownVirtualPlatform(vendor string) string {
	switch strings.ToLower(strings.TrimSpace(vendor)) {
	case "amazon ec2":
		return "AWS EC2"
	case "alibaba cloud", "alibaba cloud computing":
		return "Aliyun"
	case "qemu":
		return "QEMU"
	case "vmware, inc.":
		return "VMware"
	case "xen":
		return "Xen"
	case "digitalocean":
		return "DigitalOcean"
	}
	return ""
}
func forwardingFlag(s string) (int, bool) {
	switch strings.TrimSpace(s) {
	case "1":
		return 1, true
	case "0":
		return 0, true
	}
	return 0, false
}
