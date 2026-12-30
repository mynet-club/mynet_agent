package creds

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

// MachineIDVersionPrefix 规范化机器码版本前缀（定长 35 字符：v1:<32hex>）。
const MachineIDVersionPrefix = "v1:"

// MachineIDPath 返回全平台统一的机器码持久化路径：$MYNET_HOME/state/machine-id。
// 遵循两层目录规范：state/ 持久保留，不再存放在可丢弃的 var/ 目录。
func MachineIDPath() string {
	return filepath.Join(utils.GetMyNetHome(), "state", "machine-id")
}

// Only mynetd opts in. Short-lived CLI commands keep resolving the current installation.
var daemonIdentity struct {
	sync.RWMutex
	path, id, fingerprint string
}

// CacheMachineID resolves the installation once before starting daemon workers.
func CacheMachineID() {
	daemonIdentity.Lock()
	defer daemonIdentity.Unlock()
	path := MachineIDPath()
	if daemonIdentity.path != path {
		daemonIdentity.id = resolveMachineID(path)
		daemonIdentity.fingerprint = fingerprintForMachine(daemonIdentity.id)
		daemonIdentity.path = path
	}
}

func MachineID() string {
	path := MachineIDPath()
	daemonIdentity.RLock()
	cached, id := daemonIdentity.path == path, daemonIdentity.id
	daemonIdentity.RUnlock()
	if cached {
		return id
	}
	return resolveMachineID(path)
}

// resolveMachineID 返回跨平台稳定机器码（格式 v1:<32hex>）。
//
// 优先级（保证同机重装/清配置后必能算出相同机器码，自动恢复原配置）：
//  1. 原生稳定硬件源（Linux /etc/machine-id 或 product_uuid、macOS IOPlatformUUID、
//     Windows MachineGuid、OpenWrt product_uuid/serial/永久 MAC）→ SHA-256 规范化并同步写 state/machine-id；
//  2. 无硬件源时读取 $MYNET_HOME/state/machine-id；
//  3. 兼容迁移旧路径 $MYNET_HOME/var/machine-id；
//  4. 仍无则生成随机 v1:<32hex> 并持久化到 $MYNET_HOME/state/machine-id。
func resolveMachineID(statePath string) string {
	// A user-confirmed independent installation must survive hardware re-detection.
	if id := readRawTrimmedFile(statePath + ".independent"); isNormalizedMachineID(id) {
		return id
	}

	// 1. 硬件确定性推导优先（确保重装/清空 MYNET_HOME 后算出完全相同的机器码）
	if raw := strings.TrimSpace(readHardwareID()); raw != "" {
		mid := normalizeMachineID(runtime.GOOS, raw)
		writeMachineIDCache(statePath, mid)
		return mid
	}

	// 2. 读取持久化 state/machine-id
	if cached := readNormalizedMachineIDFile(statePath); cached != "" {
		return cached
	}

	// 3. 兼容迁移旧版 var/machine-id
	legacyPath := filepath.Join(utils.GetMyNetHome(), "var", "machine-id")
	if legacy := readRawTrimmedFile(legacyPath); legacy != "" {
		mid := legacy
		if !isNormalizedMachineID(mid) {
			mid = normalizeMachineID(runtime.GOOS, legacy)
		}
		writeMachineIDCache(statePath, mid)
		return mid
	}

	// 4. 无任何硬件源与历史缓存时生成随机 ID 并持久化到 state/machine-id
	var buf [16]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		h, _ := os.Hostname()
		mid := normalizeMachineID(runtime.GOOS, "fallback:"+h)
		writeMachineIDCache(statePath, mid)
		return mid
	}
	mid := MachineIDVersionPrefix + hex.EncodeToString(buf[:])
	writeMachineIDCache(statePath, mid)
	return mid
}

func normalizeMachineID(goos, raw string) string {
	clean := strings.ToLower(strings.TrimSpace(raw))
	sum := sha256.Sum256([]byte(goos + "|" + clean))
	return MachineIDVersionPrefix + hex.EncodeToString(sum[:16])
}

func isNormalizedMachineID(s string) bool {
	if !strings.HasPrefix(s, MachineIDVersionPrefix) {
		return false
	}
	hexPart := strings.TrimPrefix(s, MachineIDVersionPrefix)
	if len(hexPart) != 32 {
		return false
	}
	_, err := hex.DecodeString(hexPart)
	return err == nil
}

func readNormalizedMachineIDFile(path string) string {
	s := readRawTrimmedFile(path)
	if s == "" {
		return ""
	}
	if isNormalizedMachineID(s) {
		return s
	}
	return normalizeMachineID(runtime.GOOS, s)
}

func readRawTrimmedFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func writeMachineIDCache(path, mid string) {
	if existing := readRawTrimmedFile(path); existing == mid {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(path, []byte(mid+"\n"), 0o600)
}

// PrepareSeparateMachine is called under the wizard mutation lock. Reuse the
// pending ID on a lost response, but publish it only after cloud confirmation.
func PrepareSeparateMachine() (string, func() error, error) {
	statePath := MachineIDPath()
	path := statePath + ".independent"
	pending := path + ".pending"
	id := readRawTrimmedFile(pending)
	if !isNormalizedMachineID(id) {
		var b [16]byte
		if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
			return "", nil, err
		}
		id = MachineIDVersionPrefix + hex.EncodeToString(b[:])
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return "", nil, err
		}
		if err := os.WriteFile(pending, []byte(id+"\n"), 0600); err != nil {
			return "", nil, err
		}
	}
	return id, func() error {
		daemonIdentity.Lock()
		defer daemonIdentity.Unlock()
		if err := os.Rename(pending, path); err != nil {
			return err
		}
		if daemonIdentity.path == statePath {
			daemonIdentity.id = id
			daemonIdentity.fingerprint = fingerprintForMachine(id)
		}
		return nil
	}, nil
}
