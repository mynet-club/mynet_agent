package mynet

// 启动门禁（2026-10-28 用户裁定）：
//   - 启动加速：加速节点（出口）必须已经可达，否则不启动。
//   - 启动 dns-hook：DNS 解析必须可用，否则不启动。
//
// 门禁只拦「拉起进程」这一下；用户意图（wanted）照旧保存，
// 显式启动时给驱动重载后的首次心跳留出时间；侧车和状态查询仍只取一次样本。

import (
	"errors"
	"fmt"
	"os"
	"time"
)

var errWaitingNode = errors.New("等待加速节点可达")

// 可注入，测试不打真 gnb / 系统解析器。
var (
	// probeAccelerationNodeReady 驱动探活加速节点是否可达。
	probeAccelerationNodeReady = defaultAccelerationNodeReady
	// probeDNSResolutionReady 系统解析器是否还能解析（不经过 hook）。
	probeDNSResolutionReady = defaultDNSResolutionReady
)

// defaultAccelerationNodeReady 用出口探测判加速节点是否已可达。
// 无出口配置时视为不就绪 —— 没有可加速的目标，不该起加速。
func defaultAccelerationNodeReady() bool {
	return ProbeMultiExits(currentProbeExits(), time.Now()).HasActiveExit
}

// defaultDNSResolutionReady 系统 DNS 解析可用（写后保险丝同口径）。
func defaultDNSResolutionReady() bool {
	return verifySystemDNSWorks() == nil
}

// accelerationNodeReady 加速节点（出口）是否已可达。
func accelerationNodeReady() bool {
	return probeAccelerationNodeReady()
}

// dnsResolutionReady DNS 解析是否可用。
func dnsResolutionReady() bool {
	return probeDNSResolutionReady()
}

// accelerationStartGate 启动加速前的门禁：隧道已在、节点可达。
// 返回 nil 表示可以启动；非 nil 为等待原因（用户可见话术）。
func accelerationStartGate() error {
	if liveHookTunDevice() == "" {
		return fmt.Errorf("等待隧道连接")
	}
	if !accelerationNodeReady() {
		return errWaitingNode
	}
	return nil
}

// sync-exits 重载 GNB 后，接口和路由可能先于出口心跳就绪。
// 只重读就绪条件，不重复写入配置、重载驱动、启动进程或抢控制锁。
func waitForAccelerationStart(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	err := accelerationStartGate()
	if err != errWaitingNode || len(currentProbeExits()) == 0 || dnsHookRunning() {
		return err
	}
	for err == errWaitingNode {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		time.Sleep(min(400*time.Millisecond, remaining))
		err = accelerationStartGate()
		if !DNSHookWanted() || hookStopRequested() || hookDNSInterrupted() {
			return errors.New("已取消加速启动")
		}
	}
	return err
}

// dnsHookStartGate 启动 dns-hook 前的门禁：DNS 解析可用。
// 在 accelerationStartGate 通过之后调用（先节点、后 DNS）。
func dnsHookStartGate() error {
	if pcRoutesOnly() {
		return nil
	}
	if !dnsResolutionReady() {
		return fmt.Errorf("等待 DNS 解析可用")
	}
	return nil
}

// 显式开启和 PC 策略应用共用启动顺序。调用方按是否已持有控制锁选择启动入口。
func startPCAcceleration(listen string, project func(bool) error, start func(string) int) int {
	if err := waitForAccelerationStart(8 * time.Second); err != nil {
		fmt.Println("加速：", err.Error())
		return 0
	}
	// 先投影出口，再启动 DNS，避免启动无策略的转发器。
	if err := project(false); err != nil {
		fmt.Fprintln(os.Stderr, "加速策略准备失败:", err)
		return 1
	}
	if err := dnsHookStartGate(); err != nil {
		fmt.Println("✓ 加速节点已就绪，" + err.Error())
		return 0
	}
	return start(listen)
}
