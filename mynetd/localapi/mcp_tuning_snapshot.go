package localapi

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const probeSetting = "/proc/sys/net/ipv4/tcp_mtu_probing"
const probeConfig = "/etc/sysctl.d/99-mynet-pmtu.conf"
const probeEnabled = "net.ipv4.tcp_mtu_probing=1\n"

type pmtuSnapshot struct {
	setting, config        string
	before, originalConfig string
	existed                bool
	mode                   os.FileMode
	nodeID, ip             string
	baseline               pingProbeResult
	readback               pingProbeResult
	restored               bool
}

func (p *pmtuSnapshot) read() (string, string, bool, error) {
	live, e := os.ReadFile(p.setting)
	v := strings.TrimSpace(string(live))
	if e != nil || (v != "0" && v != "1" && v != "2") {
		return "", "", false, fmt.Errorf("无法核实当前内核参数")
	}
	st, e := os.Lstat(p.config)
	if os.IsNotExist(e) {
		return v, "", false, nil
	}
	if e != nil || !st.Mode().IsRegular() || st.Size() > 4096 {
		return "", "", false, fmt.Errorf("无法安全保存原配置")
	}
	raw, e := os.ReadFile(p.config)
	return v, string(raw), true, e
}
func (p *pmtuSnapshot) sample() pingProbeResult {
	if p.ip == "" {
		return naPingProbeResult("", "未指定测量目标")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	return runLocalPingProbe(ctx, p.ip, 3, 6*time.Second)
}
func (s *Server) previewTuning(args netArgs, p *pmtuSnapshot) (any, bool) {
	live, file, exists, e := p.read()
	if e != nil {
		return netError(e.Error())
	}
	if exists {
		st, err := os.Lstat(p.config)
		if err != nil {
			return netError("原配置不可用")
		}
		p.mode = st.Mode().Perm()
	} else {
		p.mode = 0644
	}
	p.before = live
	p.originalConfig = file
	p.existed = exists
	p.nodeID = strArg(args, "peer_node_id")
	if p.nodeID != "" {
		for _, c := range s.discoverAuditCandidates() {
			if c.NodeID == p.nodeID && !c.Conflict {
				p.ip = c.VirtualIP
				break
			}
		}
		if p.ip == "" {
			return netError("未找到可测的已管理设备")
		}
	}
	p.baseline = p.sample()
	op := &networkOperation{kind: "pmtu", target: "local", owner: strArg(args, "_owner"), tuning: p}
	if !s.network.register(op) {
		return netError("预览数量已达上限")
	}
	return netArgs{"operation_id": op.id, "dry_run": true, "preflight_ok": true, "title": "本机 TCP PMTU 探测", "action": "enable_pmtu_probing", "scope": "local", "commands_preview": []string{"tcp_mtu_probing: " + live + " → 1"}, "backup_plan": "本机内存保留原参数和配置，执行后有效 1 小时，服务重启失效", "rollback_hint": "核对当前值后以原操作号预览恢复", "peer_node_id": p.nodeID}, false
}
func (p *pmtuSnapshot) write(live, file string, exists bool) error {
	if !exists {
		if err := os.Remove(p.config); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		tmp, e := os.CreateTemp(filepath.Dir(p.config), ".mynet-pmtu-*")
		if e != nil {
			return e
		}
		defer os.Remove(tmp.Name())
		_, e = tmp.WriteString(file)
		if e == nil {
			e = tmp.Chmod(p.mode)
		}
		if closeErr := tmp.Close(); e == nil {
			e = closeErr
		}
		if e != nil {
			return e
		}
		if e = os.Rename(tmp.Name(), p.config); e != nil {
			return e
		}
	}
	return os.WriteFile(p.setting, []byte(live+"\n"), 0600)
}
func (p *pmtuSnapshot) verify(restored bool) bool {
	live, file, ok, e := p.read()
	if e != nil {
		return false
	}
	if ok {
		info, err := os.Lstat(p.config)
		if err != nil || info.Mode().Perm() != p.mode {
			return false
		}
	}
	if restored {
		return live == p.before && file == p.originalConfig && ok == p.existed
	}
	return live == "1" && file == probeEnabled && ok
}
func (o *networkOperation) tune(name string, confirm bool) (any, bool) {
	p := o.tuning
	switch name {
	case "apply_network_tuning":
		if !confirm || o.state != "preview" || !p.verify(true) {
			return netError("配置已改变或已执行，需重新预览")
		}
		o.state = "unknown"
		o.expires = time.Now().Add(time.Hour)
		if err := p.write("1", probeEnabled, true); err != nil || !p.verify(false) {
			if p.write(p.before, p.originalConfig, p.existed) == nil && p.verify(true) {
				o.state = "restored"
				return netError("应用失败，已恢复原配置")
			}
			return netError("应用后无法验证原配置，请核查本机状态")
		}
		o.state = "applied"
	case "rollback_operation":
		if o.state != "applied" || !p.verify(false) {
			return netError("当前配置与操作快照不符，已停止恢复")
		}
		if !confirm {
			o.rollbackPlan = o.id
			return netArgs{"dry_run": true, "operation_id": o.id, "target": "本机", "message": "恢复 TCP PMTU 探测参数至 " + p.before + " 并恢复原持久化配置。"}, false
		}
		if o.rollbackPlan != o.id {
			return netError("须先预览恢复")
		}
		o.state = "unknown"
		if p.write(p.before, p.originalConfig, p.existed) != nil || !p.verify(true) {
			return netError("恢复结果未知，请核查本机状态")
		}
		p.restored = true
		o.state = "restored"
	}
	if o.state == "preview" || o.state == "unknown" || !p.verify(p.restored) {
		return netError("尚未执行或当前状态与快照不符")
	}
	p.readback = p.sample()
	effect := "insufficient_evidence"
	a, aok := p.baseline.AvgMS.(float64)
	b, bok := p.readback.AvgMS.(float64)
	if aok && bok && p.baseline.Sent == 3 && p.readback.Sent == 3 {
		effect = "no_improvement"
		if p.readback.Received > p.baseline.Received || p.readback.Received == p.baseline.Received && b < a {
			effect = "improved"
		}
	}
	return netArgs{"operation_id": o.id, "state": o.state, "success": true, "verified": true, "effect": effect, "peer_node_id": p.nodeID, "before_ms": p.baseline.AvgMS, "after_ms": p.readback.AvgMS, "before_loss": p.baseline.LossPct, "after_loss": p.readback.LossPct, "method": "相同目标 3 次 ICMP，仅反映观测变化，不能证明 TCP 吞吐变化"}, false
}
