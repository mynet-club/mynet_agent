package mynet

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/shared/config"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/tunnelstate"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func defaultProbePlatform(platform string, openwrt bool) bool {
	return !openwrt && (platform == "windows" || platform == "darwin" || platform == "linux")
}

func probeDefaultEnabled() bool {
	return defaultProbePlatform(runtime.GOOS, builtForOpenWrt || openWrtPrefix() != "") && os.Getenv("MYNET_PROBE_POLICY") == ""
}

// A plugin preference is local/tenant scoped, but each node loads its own marker.
type probeTarget struct {
	node, dir, plugins string
	resume             bool
}

func pendingProbeDefault(liveOnly bool) (*probeTarget, error) {
	if !probeDefaultEnabled() {
		return nil, nil
	}
	var st tunnelstate.State
	if liveOnly {
		st = tunnelstate.Load()
		if !st.WantRunning || (st.Driver != "" && st.Driver != "gnb") {
			return nil, nil
		}
	}
	store := &config.Store{}
	src, mode, err := store.ReadActiveSource()
	if err != nil || mode == nil || (mode.Active.Driver != "" && mode.Active.Driver != domain.DriverTypeGNB) {
		return nil, err
	}
	node := probeNodeID(string(mode.Mode), mode.Active.NodeID)
	if node == "" {
		return nil, nil
	}
	if st.NodeID != "" && st.NodeID != node {
		return nil, nil
	}
	dir, err := utils.NodeRuntimePath(string(mode.Mode), node)
	if err != nil {
		return nil, err
	}
	// GNB only reads the marker at launch. If the executor died between
	// creating it and reloading, finish that transition on the next start.
	marker := filepath.Join(dir, "probe.enabled")
	_, err = os.Lstat(marker)
	resume := err == nil
	if resume {
		if _, err := os.Stat(marker + ".pending"); os.IsNotExist(err) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		if raw, err := os.ReadFile(marker); err != nil || string(raw) != nativeProbeMarker {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	plugins := filepath.Join(src, "plugins")
	pc, err := store.LoadPlugin(plugins, "probe")
	if err == nil {
		if pc.Plugin != "probe" || !pc.Enabled {
			return nil, nil
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return &probeTarget{node, dir, plugins, resume}, nil
}

// ProbeMigrationNeeded is a read-only startup check. Only the executor
// verifies the live driver and changes its configuration.
func ProbeMigrationNeeded() bool {
	target, err := pendingProbeDefault(true)
	return err == nil && target != nil
}

// Prepare before projecting address.conf (macOS uses the marker). A driver
// without native discovery support must keep its old discovery behavior.
func prepareProbeDefault(d domain.VPNLifecycleDriver, liveOnly bool) (string, error) {
	g, ok := d.(*driver.GNBDriver)
	if !ok {
		return "", nil
	}
	target, err := pendingProbeDefault(liveOnly)
	if err != nil || target == nil {
		return "", err
	}
	if target.node != strconv.FormatInt(g.NodeID, 10) || target.dir != g.ConfDir {
		return "", fmt.Errorf("Probe 节点与当前驱动不匹配")
	}
	if liveOnly && (!g.RunningNodeMatches() || !g.IsProcessAlive()) {
		return "", nil
	}
	if err := g.CheckNativeProbe(); err != nil {
		return "", err
	}
	if !target.resume {
		if err := writeProbeConfig(target.plugins, target.dir, true, true); err != nil {
			return "", err
		}
	}
	return filepath.Join(target.dir, "probe.enabled"), nil
}

func finishProbeDefault(marker string) {
	if marker != "" {
		if err := os.Remove(marker + ".pending"); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Probe 迁移完成标记清理失败: %v\n", err)
		}
	}
}
