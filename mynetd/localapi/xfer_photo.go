//go:build mynet_xfer && cgo

package localapi

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

//go:embed xfer_panel.html
var xferPanel []byte

var photoNode = regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")

// The peer's address and account are never accepted from the picker.
func (s *Server) ownedPhotoPeer(ctx context.Context, c *mcpCredential, node string) (string, error) {
	if !photoNode.MatchString(node) || node == s.xfer.scope.Node {
		return "", errXferInput
	}
	return s.photoNodeIP(ctx, c, node)
}

func (s *Server) photoNodeIP(ctx context.Context, c *mcpCredential, node string) (string, error) {
	raw, status, err := s.mcpCloudCall(ctx, c, http.MethodGet, "/api/v1/nodes", nil)
	var env struct {
		Success bool
		Data    json.RawMessage
	}
	if err != nil || status != 200 || json.Unmarshal(raw, &env) != nil || !env.Success {
		return "", errXferScope
	}
	var rows []xferMap
	var page struct {
		Nodes struct{ Data []xferMap }
		Data  []xferMap
	}
	if json.Unmarshal(env.Data, &page) == nil {
		rows = page.Nodes.Data
		if rows == nil {
			rows = page.Data
		}
	} else {
		_ = json.Unmarshal(env.Data, &rows)
	}
	for _, row := range rows {
		peerID, address := row["node_id"], row["node_ip"]
		if peerID == nil {
			peerID = row["id"]
		}
		if address == nil {
			address = row["virtual_ip"]
		}
		if anyToString(peerID) != node || anyToString(row["user_id"]) != c.UserID || (row["tenant_id"] != nil && anyToString(row["tenant_id"]) != c.TenantID) {
			continue
		}
		ip := net.ParseIP(nodeIPLongToStr(address))
		if ip.To4() != nil && ip.IsPrivate() {
			return ip.String(), nil
		}
	}
	return "", errors.New("未找到同账号的组网设备，请核对节点编号")
}

type photoDestination struct {
	Node string `json:"node"`
	Cert string `json:"cert"`
}

func (x *xferService) recentPhotoDestination() *photoDestination {
	raw, err := os.ReadFile(filepath.Join(x.root, "last-photo-target.json"))
	var p photoDestination
	if err != nil || json.Unmarshal(raw, &p) != nil || !photoNode.MatchString(p.Node) || !xferUpload.MatchString(p.Cert) || p.Node == x.identity.Node {
		return nil
	}
	return &p
}

func (x *xferService) observePhotoDestination(id string, status xferMap) error {
	p, ok := x.photoTargets[id]
	if !ok {
		return nil
	}
	switch status["state"] {
	case "failed", "cancelled":
		delete(x.photoTargets, id)
	case "completed":
		// Duplicate-only batches do not prove a connection to the supplied certificate.
		committed, _ := status["committed_assets"].(float64)
		if committed > 0 && status["target_id"] == p.Node {
			raw, err := json.Marshal(p)
			if err != nil || writeAtomicFile0600(filepath.Join(x.root, "last-photo-target.json"), raw) != nil {
				return errors.New("备份已完成，但未能保存接收端")
			}
		}
		delete(x.photoTargets, id)
	}
	return nil
}

func (s *Server) photoCommand(ctx context.Context, c *mcpCredential, op string, r xferRequest) (any, error) {
	x := &s.xfer
	var result any
	call := func(args xferMap) (any, error) { err := x.native.call(args, &result); return result, err }
	if op == "photo-recent" {
		return x.recentPhotoDestination(), nil
	}
	if op == "photo-cancel" {
		if _, ok := x.photoTargets[r.ID]; !ok {
			return nil, errXferInput
		}
		return call(xferMap{"op": "cancel", "id": r.ID})
	}
	if op == "photo-status" {
		var status xferMap
		if err := x.native.call(xferMap{"op": "photo_backup_status", "id": r.ID}, &status); err != nil {
			return nil, err
		}
		return status, x.observePhotoDestination(r.ID, status)
	}
	if op == "photo-confirm" {
		sender, e := x.consume(r.ID)
		if e != nil {
			return nil, e
		}
		r.Node, r.Cert = sender.Node, sender.Cert
		op = "photo-pair"
	}
	if !photoNode.MatchString(r.Node) {
		return nil, errXferInput
	}
	if op == "photo-revoke" {
		x.offerPending = nil
		return call(xferMap{"op": "revoke_backup_sender", "node_id": r.Node})
	}
	if !xferUpload.MatchString(r.Cert) || r.Cert == x.identity.Cert {
		return nil, errXferInput
	}
	vip, err := s.ownedPhotoPeer(ctx, c, r.Node)
	if err != nil {
		return nil, err
	}
	if now, _ := s.transferScope(); now != x.scope {
		return nil, errXferScope
	}
	if op == "photo-offer" {
		return x.offer(photoDestination{r.Node, r.Cert}, r.ID)
	}
	if op == "photo-pair" {
		root := filepath.Join(x.root, "photos")
		if !privateXferDir(root) {
			return nil, errXferInput
		}
		_, err = call(xferMap{"op": "register_backup_sender", "sender": xferMap{"sender_node_id": r.Node, "sender_cert_sha256": r.Cert, "device_slug": r.Node, "save_root": root, "reserved_disk_bytes": uint64(10 << 30), "enabled": true}})
		return filepath.Join(root, r.Node), err
	}
	target := xferMap{"target_node_id": r.Node, "target_vip": vip, "target_port": 19527, "target_cert_sha256": r.Cert}
	if op == "photo-select" {
		if old := x.recentPhotoDestination(); old != nil && old.Node == r.Node && old.Cert != r.Cert {
			return nil, errors.New("接收端证书已变更，请先核实设备身份")
		}
		if _, err := call(xferMap{"op": "album_check", "target": target, "digests": []string{}}); err != nil {
			return nil, err
		}
		if now, _ := s.transferScope(); now != x.scope {
			return nil, errXferScope
		}
		raw, err := json.Marshal(photoDestination{r.Node, r.Cert})
		if err != nil {
			return nil, err
		}
		return true, writeAtomicFile0600(filepath.Join(x.root, "last-photo-target.json"), raw)
	}
	if op == "photo-check" {
		if len(r.Files) > 32 {
			return nil, errXferInput
		}
		for _, digest := range r.Files {
			if !xferUpload.MatchString(digest) {
				return nil, errXferInput
			}
		}
		reply, err := call(xferMap{"op": "album_check", "target": target, "digests": append([]string{}, r.Files...)})
		if err != nil {
			// Distinguish local routing failure from a peer that did not return a receipt.
			conn, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(vip), Port: 19527})
			if e != nil {
				return nil, errors.New("组网路由不可用，请检查本机连接")
			}
			defer conn.Close()
			if !conn.LocalAddr().(*net.UDPAddr).IP.Equal(net.ParseIP(x.identity.VIP)) {
				return nil, errors.New("接收端地址未经过本机组网，请检查连接")
			}
			return nil, errors.New("接收端未返回核对结果，请检查设备连接、配对和快传版本")
		}
		return reply, nil
	}
	if op != "photo-send" && op != "photo-repair" {
		return nil, errXferInput
	}
	files, err := x.files(r.Files)
	if err != nil {
		return nil, err
	}
	assets := []xferMap{}
	seen := map[string]bool{}
	for _, file := range files {
		f, err := os.Open(file.Abs)
		if err != nil {
			return nil, errXferInput
		}
		hash := sha256.New()
		_, err = io.Copy(hash, f)
		f.Close()
		if err != nil {
			return nil, errXferInput
		}
		id := fmt.Sprintf("%x", hash.Sum(nil))
		if seen[id] {
			continue
		}
		seen[id] = true
		// Staged copies have fresh mtimes. Normalize these private copies only.
		stamp := time.Unix(1, 0)
		if os.Chtimes(file.Abs, stamp, stamp) != nil {
			return nil, errXferInput
		}
		assets = append(assets, xferMap{"asset_id": id, "rel_path": id + "/" + file.Rel, "abs_path": file.Abs})
	}
	if now, _ := s.transferScope(); now != x.scope {
		return nil, errXferScope
	}
	var id string
	err = x.native.call(xferMap{"op": "start_photo_backup", "target": target}, &id)
	if err != nil {
		return nil, err
	}
	if err = x.native.call(xferMap{"op": "enqueue_assets", "id": id, "assets": assets, "repair": op == "photo-repair"}, nil); err != nil {
		return nil, err
	}
	if x.photoTargets == nil || len(x.photoTargets) >= 128 {
		x.photoTargets = make(map[string]photoDestination)
	}
	x.photoTargets[id] = photoDestination{Node: r.Node, Cert: r.Cert}
	return id, nil
}

func (s *Server) friendControl(ctx context.Context, c *mcpCredential, op string, r xferRequest) (any, error) {
	x := &s.xfer
	if op == "inbox" {
		var inbox struct {
			Incoming []xferMap `json:"incoming"`
		}
		if err := s.xferCloud(ctx, c, "requests", &inbox); err != nil {
			return nil, err
		}
		var list []xferMap
		for _, v := range inbox.Incoming {
			if anyToString(v["receiver_node_id"]) == x.scope.Node && v["status"] == "pending" {
				list = append(list, xferMap{"id": v["request_id"], "sender": v["sender_user_name"], "names": v["preview_names"], "bytes": v["max_bytes"]})
			}
		}
		return list, nil
	}
	path := "/api/v1/social/xfer/requests"
	payload := xferMap{}
	if op == "friend-send" {
		if !photoNode.MatchString(r.Node) {
			return nil, errXferInput
		}
		files, err := x.files(r.Files)
		if err != nil {
			return nil, err
		}
		var manifest xferMap
		if err = x.native.call(xferMap{"op": "manifest", "files": files}, &manifest); err != nil {
			return nil, err
		}
		payload = xferMap{"sender_node_id": x.scope.Node, "receiver_node_id": r.Node, "sender_cert_sha256": x.identity.Cert, "manifest_digest": manifest["manifest_digest"], "max_files": manifest["total_files"], "max_bytes": manifest["total_bytes"], "preview_names": manifest["preview_names"]}
	} else {
		if !xferID.MatchString(r.ID) {
			return nil, errXferInput
		}
		path += "/" + r.ID + "/approve"
		payload = xferMap{"receiver_port": x.identity.Port, "receiver_cert_sha256": x.identity.Cert}
	}
	raw, code, err := s.mcpCloudCall(ctx, c, "POST", path, payload)
	var env struct {
		Data struct {
			ID string `json:"request_id"`
		}
	}
	if err != nil || code < 200 || code >= 300 || json.Unmarshal(raw, &env) != nil || !xferID.MatchString(env.Data.ID) {
		return nil, errXferTicket
	}
	if now, _ := s.transferScope(); now != x.scope {
		return nil, errXferScope
	}
	if op == "friend-send" {
		return s.xferCommand(ctx, c, "queue", xferRequest{ID: env.Data.ID, Files: r.Files})
	}
	if env.Data.ID != r.ID {
		return nil, errXferTicket
	}
	if _, err = s.xferCommand(ctx, c, "accept", xferRequest{ID: r.ID}); err != nil {
		return nil, err
	}
	_, code, err = s.mcpCloudCall(ctx, c, "POST", "/api/v1/social/xfer/requests/"+r.ID+"/ready", xferMap{})
	if err != nil || code != 200 {
		return nil, errXferTicket
	}
	return nil, nil
}
