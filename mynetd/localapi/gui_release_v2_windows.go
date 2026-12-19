//go:build windows && embed && !openwrt

package localapi

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func protectedGUIPath(root, relative string, dir bool) error {
	verify := func(p string, directory bool) error {
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeIrregular != 0 ||
			(directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
			return errors.New("unprotected GUI path")
		}
		return nil
	}
	if !filepath.IsAbs(root) || !fs.ValidPath(filepath.ToSlash(relative)) {
		return errors.New("invalid GUI path")
	}
	if err := verify(root, true); err != nil {
		return err
	}
	parts := strings.Split(relative, string(os.PathSeparator))
	p := root
	for i, part := range parts {
		p = filepath.Join(p, part)
		if err := verify(p, dir || i < len(parts)-1); err != nil {
			return err
		}
	}
	return nil
}
