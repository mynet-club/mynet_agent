package endpoint

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	maxLineBytes        = 1151
	maxStateSocketBytes = 108
	defaultUDPBindBase  = 19100
	defaultGNBUDPPort   = 9016
	defaultGNBUDPTarget = "127.0.0.1:9016"
	maxV3Peers          = 32
	maxV3EdgeCandidates = 8
)

var (
	peerNamePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)
	windowsRefPattern = regexp.MustCompile(`^[A-Za-z]:/[A-Za-z0-9_./ -]{1,252}$`)
	absPathPattern    = regexp.MustCompile(`^/[A-Za-z0-9_./-]{1,254}$`)
	hostPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9][A-Za-z0-9_-]*)*$`)
)

// Refs holds the local node-owned root references read from utcd.refs.
// Private keys and certificates remain local and are never transmitted over APIs.
type Refs struct {
	IdentityRef       string
	TrustRef          string
	MaterialRef       string
	StateDir          string
	EdgeCandidates    []string
	EdgeCandidatePins []string
}

// LoadRefs parses a strict key=value utcd.refs file.
func LoadRefs(path string) (Refs, error) {
	var refs Refs
	info, err := os.Lstat(path)
	if err != nil {
		return refs, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxConfigBytes {
		return refs, errors.New("utcd.refs 必须是普通文件且不超过 64KB")
	}
	file, err := os.Open(path)
	if err != nil {
		return refs, err
	}
	defer file.Close()

	seen := make(map[string]bool)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return refs, errors.New("utcd.refs 包含无效行")
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" || val == "" || seen[key] {
			return refs, fmt.Errorf("utcd.refs 键非法或重复: %s", key)
		}
		seen[key] = true
		switch key {
		case "identity_ref":
			refs.IdentityRef = val
		case "trust_ref":
			refs.TrustRef = val
		case "material_ref":
			refs.MaterialRef = val
		case "state_dir":
			refs.StateDir = val
		case "edge_candidates":
			refs.EdgeCandidates = strings.Split(val, ",")
		case "edge_candidate_pins":
			refs.EdgeCandidatePins = strings.Split(val, ",")
		default:
			return refs, fmt.Errorf("utcd.refs 包含未知键: %s", key)
		}
	}
	if err := scanner.Err(); err != nil {
		return refs, err
	}
	if err := validateRefs(refs); err != nil {
		return refs, err
	}
	return refs, nil
}

func validateAbsRef(name, value string) error {
	return validatePlatformRef(name, value, runtime.GOOS == "windows")
}

func validatePlatformRef(name, value string, windows bool) error {
	if value == "" {
		return fmt.Errorf("utcd.refs 缺少必填字段: %s", name)
	}
	if windows {
		value = strings.ReplaceAll(value, `\`, "/")
		if !windowsRefPattern.MatchString(value) {
			return fmt.Errorf("utcd.refs %s 必须是合法 Windows 绝对路径", name)
		}
		value = value[2:]
	} else if !absPathPattern.MatchString(value) {
		return fmt.Errorf("utcd.refs %s 必须是合法绝对路径", name)
	}
	for _, seg := range strings.Split(value[1:], "/") {
		if seg == "" || seg == "." || seg == ".." || (windows && strings.TrimRight(seg, " .") != seg) {
			return fmt.Errorf("utcd.refs %s 包含非法路径段", name)
		}
	}
	if filepath.Base(value) == "utc.conf" || (windows && strings.EqualFold(filepath.Base(value), "utc.conf")) {
		return fmt.Errorf("utcd.refs %s 不得指向 GNB 投影文件名 utc.conf", name)
	}
	return nil
}

func validateRefs(refs Refs) error {
	if err := validateAbsRef("identity_ref", refs.IdentityRef); err != nil {
		return err
	}
	if err := validateAbsRef("trust_ref", refs.TrustRef); err != nil {
		return err
	}
	if err := validateAbsRef("material_ref", refs.MaterialRef); err != nil {
		return err
	}
	if err := validateAbsRef("state_dir", refs.StateDir); err != nil {
		return err
	}
	if len(refs.StateDir+"/pairs/18446744073709551615-a/control.sock") >= maxStateSocketBytes {
		return errors.New("state_dir 路径过长，无法容纳配对控制 socket")
	}
	return nil
}

func validateEndpoint(value string) (int, error) {
	host, portStr, err := net.SplitHostPort(value)
	if err != nil {
		return 0, fmt.Errorf("无效端点 %q", value)
	}
	if len(host) < 1 || len(host) >= 64 || (!hostPattern.MatchString(host) && net.ParseIP(host) == nil) || strings.HasSuffix(host, "-") || strings.HasSuffix(host, "_") {
		return 0, fmt.Errorf("无效主机名 %q", value)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || len(portStr) > 5 || strings.HasPrefix(portStr, "+") || port < 1 || port > 65535 {
		return 0, fmt.Errorf("无效端口 %q", value)
	}
	return port, nil
}

// RenderV3Config validates and renders a strict key=value utcd.conf (config_version=3).
func RenderV3Config(refs Refs, edgeCandidates []string, peers []PeerSummary) (string, error) {
	return RenderV3ControlConfig(refs, edgeCandidates, nil, peers)
}

// RenderV3ControlConfig keeps each Ctrl endpoint paired with its configured pin.
func RenderV3ControlConfig(refs Refs, edgeCandidates, pins []string, peers []PeerSummary) (string, error) {
	return renderControl(refs, edgeCandidates, pins, peers, nil)
}

// RenderLocalControlConfig skips occupied loopback ports for new peers only.
// Explicit bindings remain stable across restarts. The child owns the final bind.
func RenderLocalControlConfig(refs Refs, edgeCandidates, pins []string, peers []PeerSummary) (string, error) {
	return renderControl(refs, edgeCandidates, pins, peers, func(port int) bool {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			return false
		}
		return conn.Close() == nil
	})
}

func renderControl(refs Refs, edgeCandidates, pins []string, peers []PeerSummary, available func(int) bool) (string, error) {
	if err := validateRefs(refs); err != nil {
		return "", err
	}
	candidates := edgeCandidates
	if len(candidates) == 0 {
		if len(pins) > 0 {
			return "", errors.New("edge_candidate_pins 需要同时提供 edge_candidates")
		}
		candidates = refs.EdgeCandidates
		pins = refs.EdgeCandidatePins
	}
	if len(candidates) < 1 || len(candidates) > maxV3EdgeCandidates {
		return "", fmt.Errorf("edge_candidates 数量须在 1..%d 之间", maxV3EdgeCandidates)
	}
	cleanCandidates := make([]string, 0, len(candidates))
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if _, err := validateEndpoint(c); err != nil {
			return "", fmt.Errorf("edge_candidates %w", err)
		}
		cleanCandidates = append(cleanCandidates, c)
	}
	if len(peers) < 1 || len(peers) > maxV3Peers {
		return "", fmt.Errorf("peers 数量须在 1..%d 之间", maxV3Peers)
	}

	sortedPeers := make([]PeerSummary, len(peers))
	copy(sortedPeers, peers)
	sort.Slice(sortedPeers, func(i, j int) bool {
		return sortedPeers[i].Name < sortedPeers[j].Name
	})

	lines := []string{
		"config_version=3",
		"identity_ref=" + refs.IdentityRef,
		"trust_ref=" + refs.TrustRef,
		"material_ref=" + refs.MaterialRef,
		"state_dir=" + refs.StateDir,
		"edge_candidates=" + strings.Join(cleanCandidates, ","),
	}

	if len(pins) > 0 {
		if len(pins) != len(candidates) {
			return "", errors.New("edge_candidate_pins 数量必须与 edge_candidates 一致")
		}
		for _, pin := range pins {
			if len(pin) != 64 || strings.Trim(pin, "0123456789abcdefABCDEF") != "" || pin == strings.Repeat("0", 64) {
				return "", errors.New("edge_candidate_pins 必须为非零 64 字符十六进制值")
			}
		}
		lines = append(lines, "edge_candidate_pins="+strings.ToLower(strings.Join(pins, ",")))
	}

	seenName := make(map[string]bool, len(sortedPeers))
	seenTID := make(map[uint64]bool, len(sortedPeers))
	seenPort := make(map[int]bool, len(sortedPeers))

	// Keep existing exports stable when a newly paired peer sorts before them.
	reserved := make(map[int]bool, len(sortedPeers))
	for _, peer := range sortedPeers {
		if bind := strings.TrimSpace(peer.UDPBind); bind != "" {
			port, err := validateEndpoint(bind)
			if err != nil {
				return "", fmt.Errorf("peer %s udp_bind %w", peer.Name, err)
			}
			reserved[port] = true
		}
	}
	nextPort := defaultUDPBindBase
	for _, peer := range sortedPeers {
		name := strings.TrimSpace(peer.Name)
		if !peerNamePattern.MatchString(name) {
			return "", fmt.Errorf("非法 peer 名称: %q", peer.Name)
		}
		if seenName[name] {
			return "", fmt.Errorf("重复 peer 名称: %q", name)
		}
		seenName[name] = true
		if peer.TransportID == 0 {
			return "", fmt.Errorf("peer %s 缺少 transport_id", name)
		}
		if seenTID[peer.TransportID] {
			return "", fmt.Errorf("重复 transport_id: %d", peer.TransportID)
		}
		seenTID[peer.TransportID] = true

		bind := strings.TrimSpace(peer.UDPBind)
		if bind == "" {
			for reserved[nextPort] || (available != nil && !available(nextPort)) {
				nextPort++
				if nextPort >= defaultUDPBindBase+4*maxV3Peers {
					return "", errors.New("UTC 本机 UDP 端口已占用")
				}
			}
			bind = fmt.Sprintf("127.0.0.1:%d", nextPort)
			nextPort++
		}
		target := strings.TrimSpace(peer.UDPTarget)
		if target == "" {
			target = defaultGNBUDPTarget
		}
		bindPort, err := validateEndpoint(bind)
		if err != nil {
			return "", fmt.Errorf("peer %s udp_bind %w", name, err)
		}
		if seenPort[bindPort] {
			return "", fmt.Errorf("peer %s udp_bind 端口 %d 冲突", name, bindPort)
		}
		seenPort[bindPort] = true
		if _, err := validateEndpoint(target); err != nil {
			return "", fmt.Errorf("peer %s udp_target %w", name, err)
		}

		proto := strings.ToLower(strings.TrimSpace(peer.Protocol))
		if proto != "" && proto != "gnb" && proto != "wg" {
			return "", fmt.Errorf("peer %s 不支持的协议: %q", name, peer.Protocol)
		}

		lines = append(lines,
			fmt.Sprintf("peer.%s.transport_id=%d", name, peer.TransportID),
			fmt.Sprintf("peer.%s.udp_bind=%s", name, bind),
			fmt.Sprintf("peer.%s.udp_target=%s", name, target),
		)
		if proto == "wg" {
			lines = append(lines, fmt.Sprintf("peer.%s.protocol=wg", name))
		}
	}

	var b strings.Builder
	for _, line := range lines {
		if len(line)+1 > maxLineBytes {
			return "", fmt.Errorf("配置行超过 %d 字节上限", maxLineBytes)
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// WriteConfigAtomic writes rendered utcd.conf via temp file + rename (0600).
func WriteConfigAtomic(path, content string) error {
	if filepath.Base(path) == "utc.conf" {
		return errors.New("禁止写入 GNB 投影文件名 utc.conf")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".utcd.conf.tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ResolveLocalGNBUDPTarget returns the local loopback UDP address where gnb
// listens (127.0.0.1:<listen_port>), parsed from $MYNET_HOME/conf/*/*/node.conf.
// utcd strictly requires udp_target to match gnb's actual listening port for
// both outbound source verification (udp_source_matches) and inbound delivery.
func ResolveLocalGNBUDPTarget(myNetHome string) string {
	home := strings.TrimSpace(myNetHome)
	if home == "" {
		return defaultGNBUDPTarget
	}
	matches, err := filepath.Glob(filepath.Join(home, "conf", "*", "*", "node.conf"))
	if err != nil {
		return defaultGNBUDPTarget
	}
	sort.Strings(matches)
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if port := parseNodeConfListenPort(string(raw)); port > 0 {
			return fmt.Sprintf("127.0.0.1:%d", port)
		}
	}
	return defaultGNBUDPTarget
}

func parseNodeConfListenPort(raw string) int {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "listen") {
			continue
		}
		val := strings.TrimSpace(fields[1])
		if port, err := strconv.Atoi(val); err == nil && port >= 1 && port <= 65535 {
			return port
		}
		if _, portStr, err := net.SplitHostPort(val); err == nil {
			if port, err := strconv.Atoi(portStr); err == nil && port >= 1 && port <= 65535 {
				return port
			}
		}
	}
	return 0
}

// NodeUDPTarget resolves only this node. A sibling's port must never be used.
func NodeUDPTarget(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "node.conf"))
	if err != nil {
		return "", err
	}
	port := parseNodeConfListenPort(string(raw))
	if port == 0 {
		return "", fmt.Errorf("当前节点缺少 GNB 监听端口")
	}
	return fmt.Sprintf("127.0.0.1:%d", port), nil
}
