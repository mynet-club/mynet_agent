package mynet

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/mynet-club/mynet_agent/mynetd/bundle"
	"github.com/mynet-club/mynet_agent/shared"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func retireFriendRoutes(snap *shared.SystemSnapshot, env *domain.BundleEnvelope) error {
	path := filepath.Join(varDir(), "bundle.json.retired-lan")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var old bundle.RetiredLAN
	if err := json.Unmarshal(raw, &old); err != nil {
		return err
	}
	if old.Node != env.Node.ID || old.Device != env.Node.Interface || env.Gnb == nil {
		return nil
	}
	dev, err := managedTunnelDevice(env)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, route := range env.Network.Routes {
		keep[route.Prefix] = true
	}
	for _, dst := range old.Prefixes {
		prefix, err := netip.ParsePrefix(dst)
		if err != nil || !prefix.Addr().Is4() || prefix.Masked() != prefix ||
			(prefix.Bits() != 8 && prefix.Bits() != 16 && prefix.Bits() != 24 && !(prefix.Bits() == 32 && prefix.Addr().IsPrivate())) {
			return fmt.Errorf("invalid retired LAN prefix")
		}
		if keep[dst] || lookupRouteOwner(dst).dev != dev {
			continue
		}
		for _, c := range routeCmds(snap, RouteOp{Destination: dst, Device: dev, Action: "del"}) {
			if err := runOp(false, c.argv); err != nil && !c.optional {
				return err
			}
		}
	}
	// Preserve a newer queue if another projection completed during apply.
	if current, e := os.ReadFile(path); e == nil && string(current) == string(raw) {
		return os.Remove(path)
	}
	return nil
}

func recordFriendRoutes(env *domain.BundleEnvelope, applied []RouteOp) error {
	if env == nil || env.Gnb == nil || env.Gnb.FriendLAN == nil {
		return nil
	}
	dir, err := utils.ActiveNodeRuntimeDir()
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "friend-lan.applied")
	installed := make(map[string]bool)
	for _, r := range applied {
		if r.Action != "del" {
			installed[r.Destination] = true
		}
	}
	for _, peer := range env.Gnb.FriendLAN.Peers {
		for _, cidr := range peer.Receive {
			if !installed[cidr] {
				_ = os.Remove(path)
				return fmt.Errorf("好友网段 %s 未安装，请检查路由冲突", cidr)
			}
		}
	}
	stamp := []byte(env.Gnb.FriendLAN.Stamp + "\n")
	if err := bundle.WriteAtomic(path, stamp, 0600); err != nil {
		return err
	}
	return bundle.WriteAtomic(filepath.Join(dir, "friend-lan.host-applied"), stamp, 0600)
}
