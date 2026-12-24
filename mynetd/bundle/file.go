// Package bundle shares the desktop and embedded envelope checks and atomic file writer.
package bundle

import (
	"fmt"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/logger"
	"os"
	"path/filepath"
	"strings"
)

// Validate 按 schema 的 required 逐字段核。
//
// ⚠️ 光调 domain.DecodeBundleEnvelope **不够**：它只要求「非空 + 合法 JSON」，
// 于是后端出错时返的 `{"success":false,"error":"…"}` 会被当成合法 envelope
// 写进 var/bundle.json（实测就是这样漏过去的）。必须按 SSOT 校字段 ——
// spec/schemas/bundle-envelope-v2.schema.json 的 required 是
// schema_version / generation / checksum / generated_at / node / driver / network，
// driver 限 gnb|wireguard。
//
// checksum **只核不拦**（2026-10-12 裁定：先跑通）：值不匹配时记 warning **放行**，
// 不拒绝落盘。理由：两端 canonicalization 若有细微差异，硬拒绝会让节点拒绝**所有**
// 配置包（比拿到一份没校验的配置严重得多），而「有没有差异」这件事用告警就能先拿到 ——
// 观测一段时间、确认两端一致后，再决定是否收紧为拒绝。校验能力见
// domain.VerifyBundleChecksum（canonical 算法已冻结，fixtures 往返一致）。
func Validate(raw []byte, expectedNode string) error {
	env, err := domain.DecodeBundleEnvelope(raw)
	if err != nil {
		return err
	}
	if env.SchemaVersion < 1 {
		return fmt.Errorf("schema_version 缺失或非法（%d）—— 这不是 BundleEnvelope，像是后端的错误体", env.SchemaVersion)
	}
	if strings.TrimSpace(env.Generation) == "" {
		return fmt.Errorf("generation 为空（schema required）")
	}
	if strings.TrimSpace(env.Checksum) == "" {
		return fmt.Errorf("checksum 为空（schema required）")
	}
	if strings.TrimSpace(env.GeneratedAt) == "" {
		return fmt.Errorf("generated_at 为空（schema required）")
	}
	if strings.TrimSpace(env.Node.ID) == "" {
		return fmt.Errorf("node.id 为空（schema required）")
	}
	if err := CheckNode(env, expectedNode); err != nil {
		return err
	}
	switch env.Driver {
	case domain.VPNDriverType("gnb"), domain.VPNDriverType("wireguard"):
	default:
		return fmt.Errorf("driver = %q，schema 只允许 gnb|wireguard", env.Driver)
	}
	// 只核不拦：不匹配记 warning 放行（详见函数注释）。
	if err := domain.VerifyBundleChecksum(raw); err != nil {
		logger.Warn("bundle checksum 不匹配（放行，仅告警）",
			"node", env.Node.ID, "generation", env.Generation, "err", err)
	}
	return nil
}

// WriteAtomic 随机临时文件 + rename，避免并发写同一 .tmp 文件产生 rename 竞态。
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// CheckNode guards both downloaded and already cached envelopes.
func CheckNode(env *domain.BundleEnvelope, expected string) error {
	if env == nil || strings.TrimSpace(env.Node.ID) == "" || (expected != "" && env.Node.ID != expected) || (env.Gnb != nil && env.Gnb.Identity.NodeID != "" && env.Gnb.Identity.NodeID != env.Node.ID) {
		return fmt.Errorf("bundle identity mismatch")
	}
	return nil
}
