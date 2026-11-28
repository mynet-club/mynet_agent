package main

import (
	"context"
	"sort"
	"strings"
	"time"
)

const (
	defaultNetWatchInterval = 5 * time.Second
	defaultNetWatchDebounce = 2 * time.Second
	defaultNetWatchCooldown = 15 * time.Second
)

// netChangeWatcher 轻量监听本机非回环物理网卡 IPv4 集合变化（例如 Wi-Fi 与手机热点切换）。
//
// 设计原则：
//   - 仅使用标准库 net.Interfaces()（通过 collectLocalNonLoopbackIPs），不碰 OS 路由/防火墙（满足 guard B2）；
//   - 首次采样只建立基线，不触发重载；
//   - 断网过渡态（新 IP 集合为空）不触发重载，等待新出口就绪后再触发；
//   - 防抖 + 冷却（cooldown）避免网卡抖动导致反复重启隧道。
type netChangeWatcher struct {
	pollInterval time.Duration
	debounce     time.Duration
	cooldown     time.Duration

	collectIPs func() []string
	now        func() time.Time
	onChange   func(oldIPs, newIPs []string)

	initialized bool
	lastIPs     []string
	lastTrigger time.Time
}

func newNetChangeWatcher(onChange func(oldIPs, newIPs []string)) *netChangeWatcher {
	return &netChangeWatcher{
		pollInterval: defaultNetWatchInterval,
		debounce:     defaultNetWatchDebounce,
		cooldown:     defaultNetWatchCooldown,
		collectIPs:   collectLocalNonLoopbackIPs,
		now:          time.Now,
		onChange:     onChange,
	}
}

func normalizeIPList(ips []string) []string {
	if len(ips) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ips))
	out := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func sameIPList(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// checkOnce 执行一次网卡 IP 采样；若检测到有效变更且未处于冷却期，返回 (true, oldIPs, newIPs)。
func (w *netChangeWatcher) checkOnce() (bool, []string, []string) {
	if w == nil || w.collectIPs == nil {
		return false, nil, nil
	}
	curr := normalizeIPList(w.collectIPs())
	if !w.initialized {
		w.initialized = true
		w.lastIPs = curr
		return false, nil, nil
	}
	// 完全断网过渡态（无任何物理 IPv4）：不空转重载，保留旧基线，待新网络上来后对比触发。
	if len(curr) == 0 {
		return false, nil, nil
	}
	if sameIPList(w.lastIPs, curr) {
		return false, nil, nil
	}
	now := w.now()
	if !w.lastTrigger.IsZero() && w.cooldown > 0 && now.Sub(w.lastTrigger) < w.cooldown {
		return false, nil, nil
	}
	prev := append([]string(nil), w.lastIPs...)
	w.lastIPs = curr
	w.lastTrigger = now
	return true, prev, curr
}

func (w *netChangeWatcher) run(ctx context.Context) {
	if w == nil || w.onChange == nil {
		return
	}
	interval := w.pollInterval
	if interval <= 0 {
		interval = defaultNetWatchInterval
	}
	// 建立初始基线
	w.checkOnce()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			changed, oldIPs, newIPs := w.checkOnce()
			if !changed {
				continue
			}
			// 短暂防抖，等 DHCP/默认路由完全落稳再触发驱动重探测
			if w.debounce > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(w.debounce):
				}
			}
			w.onChange(oldIPs, newIPs)
		}
	}
}
