package main

import (
	"reflect"
	"testing"
	"time"
)

func TestNetChangeWatcher_BaselineAndOrderInsensitive(t *testing.T) {
	ips := []string{"192.168.3.136", "10.0.0.2"}
	now := time.Date(2026, 11, 29, 6, 0, 0, 0, time.UTC)
	w := &netChangeWatcher{
		cooldown:   15 * time.Second,
		collectIPs: func() []string { return ips },
		now:        func() time.Time { return now },
	}

	if changed, _, _ := w.checkOnce(); changed {
		t.Fatalf("首次建立基线不应触发变更")
	}

	// 同集合不同顺序不应触发
	ips = []string{"10.0.0.2", "192.168.3.136"}
	if changed, _, _ := w.checkOnce(); changed {
		t.Fatalf("相同 IP 集合仅顺序不同不应触发变更")
	}
}

func TestNetChangeWatcher_SwitchOfflineAndCooldown(t *testing.T) {
	ips := []string{"192.168.3.136"}
	now := time.Date(2026, 11, 29, 6, 0, 0, 0, time.UTC)
	w := &netChangeWatcher{
		cooldown:   15 * time.Second,
		collectIPs: func() []string { return ips },
		now:        func() time.Time { return now },
	}

	// 1. 基线
	w.checkOnce()

	// 2. 断网过渡态（空集合）不触发
	ips = nil
	if changed, _, _ := w.checkOnce(); changed {
		t.Fatalf("断网空 IP 集合不应触发重载")
	}

	// 3. 切到手机热点 IP → 触发一次
	ips = []string{"172.20.10.2"}
	changed, oldIPs, newIPs := w.checkOnce()
	if !changed {
		t.Fatalf("切换到新出口 IP 应当触发重探测")
	}
	if !reflect.DeepEqual(oldIPs, []string{"192.168.3.136"}) || !reflect.DeepEqual(newIPs, []string{"172.20.10.2"}) {
		t.Fatalf("变更前后 IP 不符: old=%v new=%v", oldIPs, newIPs)
	}

	// 4. 冷却期内抖动切回 → 抑制
	now = now.Add(5 * time.Second)
	ips = []string{"192.168.3.136"}
	if changed, _, _ := w.checkOnce(); changed {
		t.Fatalf("冷却期内不应重复触发")
	}

	// 5. 冷却期过后 → 正常触发
	now = now.Add(20 * time.Second)
	changed, oldIPs, newIPs = w.checkOnce()
	if !changed {
		t.Fatalf("冷却期过后切回原网络应当触发重探测")
	}
	if !reflect.DeepEqual(oldIPs, []string{"172.20.10.2"}) || !reflect.DeepEqual(newIPs, []string{"192.168.3.136"}) {
		t.Fatalf("冷却后变更前后 IP 不符: old=%v new=%v", oldIPs, newIPs)
	}
}
