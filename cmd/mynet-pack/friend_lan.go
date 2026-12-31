package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var (
	friendLANMaxBinaryBytes int64 = 128 << 20 // 128 MiB bounded read cap
	friendLANReadChunkSize        = 64 << 10  // 64 KiB streaming read window
)

type friendLANBinaryRule struct {
	baseName string
	markers  []string
}

var friendLANRules = map[string][]friendLANBinaryRule{
	"gnb": {
		{
			baseName: "gnb",
			markers: []string{
				"friend-lan.ready",
				"#fl1p:",
				"friend-lan.lease",
				"#fl1end:",
			},
		},
	},
	"mynet-agent": {
		{
			baseName: "mynetd",
			markers: []string{
				"friend-lan.ready",
				"/api/v1/node/friend-lan",
			},
		},
		{
			baseName: "mynet",
			markers: []string{
				"#fl1p:",
				"friend-lan.applied",
			},
		},
	},
}

var friendLANSupportedOS = map[string]bool{
	"linux":   true,
	"openwrt": true,
	"darwin":  true,
	"windows": true,
}

// checkFriendLANPayload verifies that a staged payload for gnb or mynet-agent
// contains regular, non-symlink binaries carrying all required Friend LAN
// isolation capability markers without executing any binary.
func checkFriendLANPayload(product, targetOS, payload string) error {
	normProduct := strings.ToLower(strings.TrimSpace(product))
	rules, ok := friendLANRules[normProduct]
	if !ok {
		return nil
	}

	normOS := strings.ToLower(strings.TrimSpace(targetOS))
	if !friendLANSupportedOS[normOS] {
		return fmt.Errorf("friend-lan gate: unsupported target OS %q for product %q", targetOS, normProduct)
	}

	if strings.TrimSpace(payload) == "" {
		return fmt.Errorf("friend-lan gate: empty payload path for product %q (%s)", normProduct, normOS)
	}

	if err := verifyRegularDir(payload, "payload"); err != nil {
		return fmt.Errorf("friend-lan gate (%s/%s): %w", normProduct, normOS, err)
	}

	binDir := filepath.Join(payload, "bin")
	if err := verifyRegularDir(binDir, "bin"); err != nil {
		return fmt.Errorf("friend-lan gate (%s/%s): %w", normProduct, normOS, err)
	}

	for _, rule := range rules {
		binName := rule.baseName
		if normOS == "windows" {
			binName += ".exe"
		}
		relPath := filepath.ToSlash(filepath.Join("bin", binName))
		fullPath := filepath.Join(binDir, binName)
		if err := checkFriendLANBinary(fullPath, relPath, rule.markers); err != nil {
			return fmt.Errorf("friend-lan gate (%s/%s): %w", normProduct, normOS, err)
		}
	}

	return nil
}

func verifyRegularDir(path, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect %s directory: %w", label, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s directory must not be a symlink", label)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s path is not a directory", label)
	}
	return nil
}

func checkFriendLANBinary(fullPath, relPath string, markers []string) error {
	info, err := os.Lstat(fullPath)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", relPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s must not be a symlink", relPath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file", relPath)
	}

	maxBytes := friendLANMaxBinaryBytes
	if maxBytes <= 0 {
		return fmt.Errorf("invalid max binary read limit: %d", maxBytes)
	}
	if info.Size() > maxBytes {
		return fmt.Errorf("%s size %d exceeds bounded read limit %d", relPath, info.Size(), maxBytes)
	}

	f, err := os.Open(fullPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", relPath, err)
	}
	defer f.Close()

	openInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat opened %s: %w", relPath, err)
	}
	if !openInfo.Mode().IsRegular() || !os.SameFile(info, openInfo) {
		return fmt.Errorf("%s changed or is not a regular file", relPath)
	}

	missing, err := scanMarkersBounded(f, markers, maxBytes, friendLANReadChunkSize)
	if err != nil {
		return fmt.Errorf("scan %s: %w", relPath, err)
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s missing required markers: %s", relPath, strings.Join(missing, ", "))
	}
	return nil
}

func scanMarkersBounded(r io.Reader, markers []string, maxBytes int64, chunkSize int) ([]string, error) {
	if len(markers) == 0 {
		return nil, nil
	}

	markerBytes := make([][]byte, len(markers))
	maxMarkerLen := 0
	for i, m := range markers {
		b := []byte(m)
		markerBytes[i] = b
		if len(b) > maxMarkerLen {
			maxMarkerLen = len(b)
		}
	}

	if chunkSize < maxMarkerLen {
		chunkSize = maxMarkerLen
	}
	if chunkSize < 1 {
		chunkSize = 1
	}

	overlap := 0
	if maxMarkerLen > 1 {
		overlap = maxMarkerLen - 1
	}

	buf := make([]byte, overlap+chunkSize)
	found := make([]bool, len(markers))
	remaining := len(markers)
	carry := 0
	var totalRead int64

	limited := io.LimitReader(r, maxBytes+1)
	for {
		n, err := limited.Read(buf[carry : carry+chunkSize])
		if n > 0 {
			totalRead += int64(n)
			if totalRead > maxBytes {
				return nil, fmt.Errorf("read exceeds bounded limit %d bytes", maxBytes)
			}
			window := buf[:carry+n]
			for i, m := range markerBytes {
				if !found[i] && bytes.Contains(window, m) {
					found[i] = true
					remaining--
				}
			}
			if remaining == 0 {
				return nil, nil
			}
			if overlap > 0 {
				if len(window) > overlap {
					copy(buf[:overlap], window[len(window)-overlap:])
					carry = overlap
				} else {
					carry = len(window)
				}
			} else {
				carry = 0
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
	}

	var missing []string
	for i, m := range markers {
		if !found[i] {
			missing = append(missing, m)
		}
	}
	return missing, nil
}
