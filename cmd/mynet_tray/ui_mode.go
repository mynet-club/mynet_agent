package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

const (
	uiModeLite   = "lite"
	uiModeExpert = "expert"
	uiModePath   = "/api/v1/ui/mode"
)

// uiMenuLayout 描述不同界面模式（极简模式 vs 专业模式）下托盘菜单的可见性与文案差异。
type uiMenuLayout struct {
	Mode              string
	PanelTitle        string
	PanelTooltip      string
	ModeSwitchTitle   string
	ModeSwitchTooltip string
	ShowPeers         bool
	ShowTraffic       bool
	ShowRefreshRoutes bool
	ShowCloudNodes    bool
	ShowDiag          bool
	ShowAccelAdvanced bool // DNS 状态行 + 管理域名入口
}

func normalizeTrayUIMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "expert", "pro":
		return uiModeExpert
	default:
		return uiModeLite
	}
}

func menuLayoutForUIMode(mode string) uiMenuLayout {
	if normalizeTrayUIMode(mode) == uiModeExpert {
		return uiMenuLayout{
			Mode:              uiModeExpert,
			PanelTitle:        "打开专业面板",
			PanelTooltip:      "打开本机专业控制台（完整配置、路由与节点管理）",
			ModeSwitchTitle:   "极简模式",
			ModeSwitchTooltip: "精简托盘菜单，并同步切换本机界面",
			ShowPeers:         true,
			ShowTraffic:       true,
			ShowRefreshRoutes: true,
			ShowCloudNodes:    true,
			ShowDiag:          true,
			ShowAccelAdvanced: true,
		}
	}
	return uiMenuLayout{
		Mode:              uiModeLite,
		PanelTitle:        "打开极简面板",
		PanelTooltip:      "打开本机极简模式面板（轻量双栏视图）",
		ModeSwitchTitle:   "专业模式",
		ModeSwitchTooltip: "显示完整设置，并同步切换本机界面",
		ShowPeers:         false,
		ShowTraffic:       false,
		ShowRefreshRoutes: false,
		ShowCloudNodes:    false,
		ShowDiag:          false,
		ShowAccelAdvanced: false,
	}
}

// PanelURLForMode 按当前模式决定托盘「打开面板」的落点。
func PanelURLForMode(base, mode string) string {
	if normalizeTrayUIMode(mode) == uiModeExpert {
		return "http://" + base + "/gui/local/home"
	}
	return "http://" + base + "/gui/lite"
}

func (a *App) currentUIMode() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return normalizeTrayUIMode(a.uiMode)
}

func (a *App) setUIModeLocal(mode string) bool {
	norm := normalizeTrayUIMode(mode)
	a.mu.Lock()
	changed := a.uiMode != norm
	a.uiMode = norm
	a.mu.Unlock()
	return changed
}

// syncUIMode 从本机 localapi 拉取当前 GUI/托盘共享模式，变更时触发重绘。
func (a *App) syncUIMode() {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	code, body, err := a.getJSON(uiModePath)
	if err != nil || code != http.StatusOK {
		return
	}
	var env struct {
		Success bool `json:"success"`
		Data    struct {
			Mode string `json:"mode"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &env) != nil || !env.Success || (env.Data.Mode != uiModeLite && env.Data.Mode != uiModeExpert) {
		return
	}
	if a.setUIModeLocal(env.Data.Mode) {
		a.render()
	}
}

// toggleUIMode 在极简模式与专业模式间切换，并同步写回 localapi。
func (a *App) toggleUIMode() {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	next := uiModeExpert
	if a.currentUIMode() == uiModeExpert {
		next = uiModeLite
	}
	code, body, err := a.putJSON(uiModePath, map[string]any{
		"mode":   next,
		"source": "tray",
	})
	if err != nil || code != http.StatusOK {
		a.notice("切换模式失败：" + safeText(apiErr(code, body, err).Error(), 80))
		return
	}
	var result struct {
		Success bool `json:"success"`
		Data    struct {
			Mode string `json:"mode"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &result) != nil || !result.Success || result.Data.Mode != next {
		a.notice("切换模式失败：本机服务未确认")
		return
	}
	a.setUIModeLocal(next)
	if next == uiModeExpert {
		a.notice("已切换到专业模式")
	} else {
		a.notice("已切换到极简模式")
	}
}
