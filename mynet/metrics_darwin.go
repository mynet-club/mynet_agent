package mynet

import (
	"encoding/binary"
	"sync"
	"time"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// Resolve the public Mach host APIs once. Keep one host send right for
// process lifetime instead of acquiring a new right on each sample.
type hostStats func(uint32, int32, *uint32, *uint32) int32
type machHost struct {
	port    uint32
	cpu, vm hostStats
}

var loadHost = sync.OnceValue(func() machHost {
	var host machHost
	var self func() uint32
	purego.RegisterLibFunc(&self, purego.RTLD_DEFAULT, "mach_host_self")
	purego.RegisterLibFunc(&host.cpu, purego.RTLD_DEFAULT, "host_statistics")
	purego.RegisterLibFunc(&host.vm, purego.RTLD_DEFAULT, "host_statistics64")
	host.port = self()
	return host
})

func darwinMemUsedMB() uint64 {
	h := loadHost()
	// HOST_VM_INFO64. The first 33 natural_t words of vm_statistics64
	// include active_count, wire_count and compressor_page_count.
	var vm [128]uint32
	n := uint32(len(vm))
	if h.vm(h.port, 4, &vm[0], &n) != 0 || n < 33 {
		return 0
	}
	return (uint64(vm[1]) + uint64(vm[3]) + uint64(vm[32])) * uint64(unix.Getpagesize()) >> 20
}

func darwinTicks() (cpuJiffies, bool) {
	h := loadHost()
	var ticks [4]uint32 // HOST_CPU_LOAD_INFO: user, system, idle, nice.
	n := uint32(len(ticks))
	if h.cpu(h.port, 3, &ticks[0], &n) != 0 || n != 4 {
		return cpuJiffies{}, false
	}
	j := cpuJiffies{idle: uint64(ticks[2])}
	for _, t := range ticks {
		j.total += uint64(t)
	}
	return j, true
}

func collectDarwinSystemMetrics(m *Metrics) {
	total, _ := unix.SysctlUint64("hw.memsize")
	m.System.MemTotalMB = total >> 20
	m.System.MemUsedMB = darwinMemUsedMB()
	if b, err := unix.SysctlRaw("vm.loadavg"); err == nil && len(b) >= 24 {
		// struct loadavg: three uint32 samples, alignment padding, then a long.
		scale := binary.NativeEndian.Uint64(b[16:])
		if scale > 0 {
			m.System.Load1 = round2(float64(binary.NativeEndian.Uint32(b)) / float64(scale))
		}
	}
	if tv, err := unix.SysctlTimeval("kern.boottime"); err == nil {
		m.System.UptimeSec = time.Now().Unix() - tv.Sec
	}
	m.System.CPUPercent = sampleCPU(darwinTicks)
}

func collectPlatformSystemMetrics(m *Metrics) { collectDarwinSystemMetrics(m) }
