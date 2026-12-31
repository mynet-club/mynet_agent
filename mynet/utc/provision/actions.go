package provision

import (
	"errors"
	"strconv"
)

// Action is an explicit user command. Only the authenticated API supplies the
// topology, enrollment material and approval revision.
type Action struct {
	Node      string `json:"node_id"`
	Operation string `json:"operation"`
	Peer      string `json:"peer_id,omitempty"`
}

func (a Action) Valid() bool {
	if !validID(a.Node) {
		return false
	}
	switch a.Operation {
	case "pair", "revoke":
		return validID(a.Peer) && a.Peer != a.Node
	case "enroll", "sync", "enable":
		return a.Peer == ""
	}
	return false
}

type Outcome struct {
	Cloud   string `json:"cloud"`
	Applied bool   `json:"applied"`
	Message string `json:"message"`
}

// ActionHost is the local end of the transaction. No API credentials or
// transport policy cross this boundary.
type ActionHost interface {
	Identity
	Intent(peer uint64, on bool) error
	Result(peer uint64, state, reason string) error
	Apply(Topology) error
	Configured() bool
	Enable() error
	Disable() error
	PendingRevokes() ([]uint64, error)
}

type approval struct {
	ID        uint64 `json:"id"`
	Pair      uint64 `json:"pair_id"`
	Transport string `json:"transport_id"`
	State     string `json:"state"`
	Revision  uint64 `json:"revision"`
}

// RevokePending binds the recovery marker to the originating node. An off
// intent alone (including a not_found outcome) never authorizes a stop.
func RevokePending(node string) string { return "revoked_pending_projection:" + node }

func (m Client) approvals() ([]approval, error) {
	var list struct {
		Items []approval `json:"items"`
	}
	if err := m.request("GET", "pair-requests", nil, &list); err != nil {
		return nil, err
	}
	if list.Items == nil {
		return nil, errors.New("云端配对清单不完整")
	}
	return list.Items, nil
}

func (m Client) revoke(peer string) (bool, error) {
	items, err := m.approvals()
	if err != nil {
		return false, err
	}
	byPair := map[uint64][]approval{}
	for _, r := range items {
		if r.State == "approved" {
			byPair[r.Pair] = append(byPair[r.Pair], r)
		}
	}
	var selected *approval
	for id, rows := range byPair {
		var self, other *approval
		for i := range rows {
			switch rows[i].Transport {
			case m.Node:
				self = &rows[i]
			case peer:
				other = &rows[i]
			}
		}
		if self == nil || other == nil {
			continue
		}
		if selected != nil || len(rows) != 2 || id == 0 || self.ID == 0 || other.ID == 0 || self.ID == other.ID || self.Revision == 0 || other.Revision == 0 {
			return false, errors.New("云端配对记录存在冲突，请刷新后重试")
		}
		selected = self
		if other.Revision > self.Revision {
			selected = other
		}
	}
	if selected == nil {
		return false, nil
	}
	var reply struct {
		Item approval `json:"item"`
	}
	path := "pair-requests/" + strconv.FormatUint(selected.ID, 10) + "/revoke"
	if err := m.request("POST", path, map[string]any{"expected_revision": selected.Revision, "reason": "MyNet UTC 断开配对"}, &reply); err != nil {
		return false, err
	}
	if reply.Item.Pair != selected.Pair || reply.Item.State != "revoked" {
		return false, errors.New("云端未确认该配对已撤销")
	}
	return true, nil
}

// Execute keeps local intent, cloud acceptance and projection separate.
// A projection failure must never replay an already accepted cloud write.
func (m Client) Execute(a Action, h ActionHost) (out Outcome, err error) {
	if h == nil || !a.Valid() || a.Node != m.Node || !m.current() {
		return out, ErrAccount
	}
	if a.Operation == "enable" && h.Configured() {
		return m.enable(h, out)
	}
	id, _ := strconv.ParseUint(a.Peer, 10, 64)
	if a.Operation == "revoke" {
		pending, e := h.PendingRevokes()
		if e != nil {
			return out, e
		}
		for _, peer := range pending {
			if peer == id {
				return out, errors.New("前次撤销尚未同步，请先同步配置")
			}
		}
	}
	if id != 0 {
		if err = h.Intent(id, a.Operation == "pair"); err != nil {
			return out, err
		}
		if !m.current() {
			return out, ErrAccount
		}
	}
	if a.Operation == "pair" {
		defer func() {
			if !m.current() {
				return
			}
			reason, state := "waiting_projection", "pending"
			if out.Cloud != "paired" {
				reason = "cloud_sync_pending"
				var failure *responseError
				if errors.As(err, &failure) && failure.rejected() {
					state, reason = "rejected", "cloud_rejected"
					if errors.Is(err, errPeerNotRegistered) {
						reason = "peer_not_registered"
					}
				}
			}
			if e := h.Result(id, state, reason); err == nil && e != nil {
				err = e
			}
		}()
	}
	if a.Operation != "revoke" {
		if err = m.EnsureIdentity(h); err != nil {
			return out, err
		}
		if !m.current() {
			return out, ErrAccount
		}
		if a.Operation == "enroll" {
			return Outcome{"enrolled", true, "本机 UTC 身份已就绪"}, nil
		}
	}
	switch a.Operation {
	case "pair":
		if err = m.enableAndPair(a.Peer); err != nil {
			return out, err
		}
		out.Cloud = "paired"
	case "revoke":
		found, e := m.revoke(a.Peer)
		if e != nil {
			return out, e
		}
		if !found {
			return Outcome{Cloud: "not_found", Message: "已记录本地断开意图，未找到可撤销的云端配对记录"}, nil
		}
		out.Cloud = "revoked"
		if !m.current() {
			return out, ErrAccount
		}
		if err = h.Result(id, "pending", RevokePending(m.Node)); err != nil {
			return out, err
		}
	}
	cfg, e := m.Config()
	if e != nil {
		return out, e
	}
	if out.Cloud == "" {
		out.Cloud = "synced"
	}
	if cfg.Peers == nil {
		return out, errors.New("云端配置缺少对端清单")
	}
	seen := map[uint64]bool{}
	for _, p := range cfg.Peers {
		if p.ID == 0 || seen[p.ID] || strconv.FormatUint(p.ID, 10) == m.Node {
			return out, errors.New("云端对端清单无效")
		}
		seen[p.ID] = true
	}
	if a.Operation == "pair" && !seen[id] || a.Operation == "revoke" && seen[id] {
		return out, errors.New("云端配对变更尚未反映到配置，请稍后同步")
	}
	var pending []uint64
	if a.Operation == "sync" || a.Operation == "revoke" || a.Operation == "enable" {
		pending, err = h.PendingRevokes()
		if err != nil {
			return out, err
		}
		for _, peer := range pending {
			if seen[peer] {
				return out, errors.New("云端配置仍包含已撤销的对端，请稍后同步")
			}
		}
	}
	if len(cfg.Peers) == 0 {
		if a.Operation != "revoke" && (a.Operation != "sync" || len(pending) == 0) {
			return out, errors.New("云端暂无可同步的 UTC 配对")
		}
		// An incomplete snapshot must not stop another approved pair.
		items, e := m.approvals()
		if e != nil {
			return out, e
		}
		for _, row := range items {
			if row.Transport == m.Node && row.State == "approved" {
				return out, errors.New("云端仍有已批准配对，请稍后同步")
			}
		}
		if !m.current() {
			return out, ErrAccount
		}
		if err = h.Disable(); err != nil {
			return out, err
		}
	} else if !m.current() {
		return out, ErrAccount
	} else if err = h.Apply(cfg); err != nil {
		return out, err
	}
	for _, peer := range pending {
		if !m.current() {
			return out, ErrAccount
		}
		if err = h.Result(peer, "", ""); err != nil {
			return out, err
		}
	}
	if a.Operation == "enable" {
		return m.enable(h, out)
	}
	out.Applied = true
	switch out.Cloud {
	case "paired":
		out.Message = "云端配对已受理，本机配置已更新，等待运行状态确认"
	case "revoked":
		out.Message = "已撤销云端配对，等待本机更新连接状态"
	default:
		out.Message = "UTC 配置已同步"
	}
	return out, nil
}

func (m Client) enable(h ActionHost, out Outcome) (Outcome, error) {
	if !m.current() {
		return out, ErrAccount
	}
	if err := h.Enable(); err != nil {
		return out, err
	}
	out.Applied = true
	out.Message = "本机 UTC 已开启，等待运行状态确认"
	return out, nil
}
