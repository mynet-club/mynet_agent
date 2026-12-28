package localapi

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	UIModeLite   = "lite"
	UIModeExpert = "expert"
)

// UIModeState 记录本机 GUI 与托盘共享的界面模式（极速模式 vs 专家模式）。
type UIModeState struct {
	Mode      string `json:"mode"`
	Source    string `json:"source"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

var uiModeMu sync.Mutex

func (s *Server) registerUIModeRoutes() {
	s.mux.HandleFunc("/api/v1/ui/mode", s.handleUIMode)
}

func uiModeFilePath() string {
	return filepath.Join(mcpHomeDir(), "var", "ui-mode.json")
}

// normalizeUIMode 统一模式词：lite -> lite，expert/pro -> expert；其它非法。
func normalizeUIMode(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "lite", "extreme":
		return UIModeLite, true
	case "expert", "pro":
		return UIModeExpert, true
	default:
		return "", false
	}
}

func loadUIModeState() UIModeState {
	uiModeMu.Lock()
	defer uiModeMu.Unlock()
	def := UIModeState{Mode: UIModeLite, Source: "default"}
	raw, err := os.ReadFile(uiModeFilePath())
	if err != nil {
		return def
	}
	var st UIModeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return def
	}
	mode, ok := normalizeUIMode(st.Mode)
	if !ok {
		return def
	}
	st.Mode = mode
	if strings.TrimSpace(st.Source) == "" {
		st.Source = "default"
	}
	return st
}

func saveUIModeState(mode, source string) (UIModeState, error) {
	uiModeMu.Lock()
	defer uiModeMu.Unlock()
	src := strings.TrimSpace(source)
	if src == "" {
		src = "unknown"
	}
	st := UIModeState{
		Mode:      mode,
		Source:    src,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	path := uiModeFilePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return UIModeState{}, err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return UIModeState{}, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return UIModeState{}, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return UIModeState{}, err
	}
	return st, nil
}

func (s *Server) handleUIMode(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"data":    loadUIModeState(),
		})
	case http.MethodPut, http.MethodPost:
		var req struct {
			Mode   string `json:"mode"`
			Source string `json:"source"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"success": false,
				"message": "无效的请求体",
			})
			return
		}
		mode, ok := normalizeUIMode(req.Mode)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"success": false,
				"message": "mode 仅支持 lite 或 expert",
			})
			return
		}
		st, err := saveUIModeState(mode, req.Source)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"success": false,
				"message": "保存界面模式失败",
			})
			return
		}
		s.events.signalMode()
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"data":    st,
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"success": false,
			"message": "method not allowed",
		})
	}
}
