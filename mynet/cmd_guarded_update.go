package mynet

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Only public identity data and a digest of file metadata cross the SSH boundary.
type updateEvidence struct {
	Node     string `json:"node_id"`
	Public   string `json:"public_fingerprint"`
	Storage  string `json:"storage_id"`
	Version  string `json:"version"`
	Platform string `json:"platform"`
	Channel  string `json:"channel"`
	Healthy  bool   `json:"healthy"`
	Pending  bool   `json:"pending"`
	Rollback bool   `json:"rollback_ready"`
	Target   string `json:"target_version,omitempty"`
	Plan     string `json:"plan,omitempty"`
}

func identityEvidence(dir, id string) (string, string, error) {
	path := filepath.Join(dir, "security", id)
	priv, err := os.Lstat(path + ".private")
	if err != nil || !priv.Mode().IsRegular() || priv.Size() != 128 {
		return "", "", errors.New("无法确认现有 GNB 身份存储")
	}
	pub, err := os.Lstat(path + ".public")
	if err != nil || !pub.Mode().IsRegular() || pub.Size() != 64 {
		return "", "", errors.New("无法确认身份公钥")
	}
	b, err := os.ReadFile(path + ".public")
	if err != nil {
		return "", "", err
	}
	key, err := hex.DecodeString(string(b))
	if err != nil {
		return "", "", err
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(key))
	storage := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%d:%d:%s", dir, id, priv.Size(), priv.ModTime().UnixNano(), identityFileID(priv)))))
	return fingerprint, storage, nil
}

func guardedUpdate(args []string) (updateEvidence, error) {
	var out updateEvidence
	// An explicit channel is an assertion, never an override of remote policy.
	expectedChannel := ""
	if len(args) >= 3 && args[len(args)-2] == "--channel" {
		expectedChannel = args[len(args)-1]
		switch expectedChannel {
		case "stable", "beta", "dev":
		default:
			return out, errors.New("无效的升级渠道")
		}
		args = args[:len(args)-2]
	}
	if len(args) < 1 || len(args) > 2 {
		return out, errors.New("缺少原位升级动作")
	}
	action := args[0]
	write := action == "apply" || action == "rollback"
	if (!write && (action != "inspect" && action != "preview" || len(args) != 1)) || (write && len(args) != 2) {
		return out, errors.New("原位升级参数无效")
	}
	state := filepath.Join(utils.GetMyNetHome(), "state")
	if write {
		unlock, e := upgrade.LockUpdates(state)
		if e != nil {
			return out, e
		}
		defer unlock()
	}
	form, id := utils.ActiveNodeInfo()
	dir, e := utils.NodeRuntimePath(form, id)
	if e != nil || id == "" {
		return out, errors.New("没有有效的活动节点")
	}
	pub, store, e := identityEvidence(dir, id)
	if e != nil {
		return out, e
	}
	policy, e := upgrade.LoadPolicy(filepath.Dir(utils.ModeFilePath()))
	if e != nil {
		return out, e
	}
	if expectedChannel != "" && expectedChannel != policy.Channel {
		return out, errors.New("目标机升级渠道与预期不一致")
	}
	pending, e := upgrade.LoadPending(state)
	if e != nil {
		return out, e
	}
	status := ComputeNodeStatus()
	out = updateEvidence{Node: id, Public: pub, Storage: store, Version: Version, Platform: upgrade.HostPlatform(), Channel: policy.Channel, Pending: pending != nil}
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if resp, err := client.Get("http://127.0.0.1:8096/api/v1/upgrade/status"); err == nil {
		defer resp.Body.Close()
		var result struct {
			Success bool `json:"success"`
			Data    struct {
				Version string `json:"current_version"`
			} `json:"data"`
		}
		if json.NewDecoder(resp.Body).Decode(&result) == nil {
			out.Healthy = result.Success && result.Data.Version == Version && status.NodeID == id && status.State == StateRunning && !status.ConfigMismatch
		}
	}
	if pending != nil && pending.Managed && pending.SnapshotComplete && pending.Component == upgrade.ComponentMynet && pending.ToVersion == Version {
		out.Rollback = true
		out.Target = pending.FromVersion
		out.Plan = planDigest(out, pending.StartedAt)
	}
	if action == "inspect" {
		return out, nil
	}
	if action == "rollback" {
		if !out.Rollback || args[1] != out.Plan {
			return out, errors.New("回滚快照已变化")
		}
		return out, upgrade.RollbackPending(state, "confirmed identity-preserving rollback")
	}
	if pending != nil || !out.Healthy {
		return out, errors.New("服务尚未就绪或有挂起的升级")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return out, errors.New("当前主机不支持托管升级")
	}
	product, e := upgrade.InstalledAgentProduct()
	if e != nil {
		return out, e
	}
	artifacts, errs, e := upgrade.FetchProductsPartial("https://ctl.mynet.club", []string{product})
	if e != nil || errs[product] != nil {
		return out, errors.New("无法核实官方渠道")
	}
	candidate, reason := upgrade.SelectCandidate(artifacts, upgrade.CandidateRequest{
		Component: upgrade.ComponentMynet, Product: product, Platform: out.Platform, CurrentVersion: Version, Channel: policy.Channel, NodeID: id, PinnedVersion: policy.PinnedVersion,
		IsBlocked: func(c upgrade.Component, v string) bool { return upgrade.IsBlocked(state, c, v) },
	})
	if candidate == nil {
		if reason != "已是最新" || write {
			return out, errors.New("没有可执行的升级计划")
		}
		out.Target = Version
		return out, nil
	}
	if !strings.HasPrefix(candidate.URL, "https://") || candidate.VerifyReleaseMetadata() != nil {
		return out, errors.New("候选版本未通过发布签名校验")
	}
	out.Target = candidate.Version
	out.Plan = planDigest(out, candidate.Checksum)
	if !write {
		return out, nil
	}
	if args[1] != out.Plan {
		return out, errors.New("身份或升级计划已变化")
	}
	err := upgrade.InstallWith(*candidate, upgrade.InstallOptions{RequireSignature: true, ManagedAgent: true, FromVersion: Version, StateDir: state})
	return out, err
}
func planDigest(e updateEvidence, artifact any) string {
	raw, _ := json.Marshal([]any{e, artifact})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
