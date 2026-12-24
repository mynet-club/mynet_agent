package keys

import (
	"fmt"
	"strings"
)

// LoadSessionSigner checks the active node against its key metadata. Only
// legacy daemon layouts may omit one of the two node identifiers.
func LoadSessionSigner(dir, active string, requireBinding bool) (string, *NodeFaceSigner, error) {
	// 节点面只需私钥；公钥可缺（LoadNodePrivateKey 认两套文件名）
	priv, err := LoadNodePrivateKey(dir)
	if err != nil {
		return "", nil, fmt.Errorf("读节点密钥失败（先 mynet setup --local|--online）: %w", err)
	}
	nodeID := ""
	backPub := ""
	if meta, err := LoadNodeMeta(dir); err == nil {
		nodeID, backPub = meta.NodeID, meta.BackPubHex
	}
	if requireBinding && (active == "" || nodeID == "") {
		return "", nil, fmt.Errorf("missing node binding")
	}
	if nodeID == "" {
		nodeID = active
	}
	if active != "" && active != nodeID {
		return "", nil, fmt.Errorf("active node and key metadata disagree")
	}

	var missing []string
	if nodeID == "" {
		missing = append(missing, "node_id")
	}
	if priv == "" {
		missing = append(missing, "node.private")
	}
	if backPub == "" {
		missing = append(missing, "back_pub_hex")
	}
	if len(missing) > 0 {
		return "", nil, fmt.Errorf("%s 缺少: %s", dir, strings.Join(missing, ", "))
	}

	signer, err := NewNodeFaceSigner(priv, strings.TrimSpace(backPub))
	if err != nil {
		return "", nil, fmt.Errorf("构造节点面签名器失败: %w", err)
	}
	return nodeID, signer, nil
}
