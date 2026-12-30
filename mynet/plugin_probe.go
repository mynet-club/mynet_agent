package mynet

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/driver"
	"github.com/mynet-club/mynet_agent/shared/config"
	"github.com/mynet-club/mynet_agent/shared/domain"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

// Older local modes may only record the node in intent.json.
func probeNodeID(form, node string) string {
	if node == "" && form == utils.NodeFormLocal {
		if li, err := (&config.Store{}).LoadLocalIntent(); err == nil {
			return li.Node.ID
		}
	}
	return node
}

// The explicit plugin command overrides the default. GNB latches managed
// mode at startup; deleting a lease while running must never restore scans.
func setProbeEnabled(on bool) error {
	form, node := utils.ActiveNodeInfo()
	node = probeNodeID(form, node)
	if node == "" {
		return fmt.Errorf("请先选择节点")
	}
	dir, err := utils.NodeRuntimePath(form, node)
	if err != nil {
		return err
	}
	base, _, err := activePluginBase()
	if err != nil {
		return err
	}
	if on {
		bin := findGnbBin()
		if bin == "" {
			return fmt.Errorf("找不到 gnb")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, bin, "--version").CombinedOutput()
		if err != nil {
			return err
		}
		if err = driver.CheckGNBFeatures(out, "Probe", "probe-v1"); err != nil {
			return err
		}
	}
	return writeProbeConfig(base, dir, on, false)
}

const nativeProbeMarker = "probe-v1+native\n"

func writeProbeConfig(base, dir string, on, defaultsOnly bool) error {
	store := &config.Store{}
	marker := filepath.Join(dir, "probe.enabled")
	pc, err := store.LoadPlugin(base, "probe")
	missing := os.IsNotExist(err)
	if missing {
		pc = &domain.PluginConfig{Schema: domain.ConfigSchemaVersion, Plugin: "probe"}
	} else if err != nil {
		return err
	}
	if pc.Plugin != "probe" || (defaultsOnly && !missing && !pc.Enabled) {
		return fmt.Errorf("Probe 配置无效或已关闭")
	}
	if on {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		if _, e := os.Lstat(marker); os.IsNotExist(e) {
			// Never replay a previous activation's lease.
			if err := os.Remove(filepath.Join(dir, "probe.policy")); err != nil && !os.IsNotExist(err) {
				return err
			}
		} else if e != nil {
			return e
		} else if defaultsOnly {
			return os.ErrExist
		}
	}
	old := pc.Enabled
	pc.Enabled = on
	if missing || old != on {
		if err = store.SavePlugin(base, pc); err != nil {
			return err
		}
	}
	if on {
		if defaultsOnly {
			err = os.WriteFile(marker+".pending", []byte("v1\n"), 0600)
		}
		if err == nil {
			err = os.WriteFile(marker, []byte(nativeProbeMarker), 0600)
		}
	} else {
		err = os.Remove(marker)
		if os.IsNotExist(err) {
			err = nil
		}
	}
	if err == nil && !defaultsOnly {
		finishProbeDefault(marker)
	}
	if err != nil {
		if missing {
			_ = os.Remove(filepath.Join(base, "probe.json"))
		} else if old != on {
			pc.Enabled = old
			_ = store.SavePlugin(base, pc)
		}
	}
	return err
}

func probeStatus() int {
	form, node := utils.ActiveNodeInfo()
	node = probeNodeID(form, node)
	dir, err := utils.NodeRuntimePath(form, node)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if _, err = os.Stat(filepath.Join(dir, "probe.enabled")); os.IsNotExist(err) {
		fmt.Printf("节点 %s 未启用 Probe 启动配置\n", node)
		return 0
	} else if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("节点 %s 已配置 Probe，启动 GNB 时加载\n", node)
	f, err := os.Open(filepath.Join(dir, "probe.policy"))
	if err != nil {
		if !os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println("尚未收到策略")
		return 0
	}
	defer f.Close()
	var until int64
	var count int
	var ver string
	if _, err = fmt.Fscanf(f, "%s %d %d", &ver, &until, &count); err != nil || (ver != "probe-v1" && ver != "probe-v2") {
		fmt.Fprintln(os.Stderr, "策略格式错误")
		return 1
	}
	fmt.Println(probePolicyStatus(count, until-time.Now().Unix()))
	return 0
}

func probePolicyStatus(count int, left int64) string {
	if count == 0 && left <= 45 {
		return "暂无探测任务，等待心跳刷新"
	}
	if count > 0 && left > 0 && left <= 45 {
		return fmt.Sprintf("策略包含 %d 对节点，剩余 %d 秒", count, left)
	}
	return "策略已过期或超出有效期"
}

func applyProbe() int {
	base, _, err := activePluginBase()
	if err == nil {
		pc, e := loadPluginAt(base, "probe")
		err = e
		if err == nil {
			err = setProbeEnabled(pc.Enabled)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return probeStatus()
}
