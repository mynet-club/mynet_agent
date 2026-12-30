//go:build linux && !android

package mynet

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

// Keep the legacy intent and plugin untouched. The only driver input we
// temporarily own is its generated projection.
type sgProjection struct {
	Before    string
	Absent    bool
	Applied   string
	Projected bool `json:",omitempty"`
}

func (c *sgContext) projection(dir string, enable bool, apply bool) error {
	path := filepath.Join(dir, "proxy.conf")
	raw, e := os.ReadFile(path)
	absent := os.IsNotExist(e)
	if e != nil && !absent {
		return e
	}
	old := string(raw)
	prev := c.state.Projection
	if !enable && prev == nil {
		return nil
	}
	want := ""
	if enable {
		if len(c.auth) == 0 {
			return domain.ErrExitUnauthorized
		}
		conf := domain.PluginProxyConfig{Role: "client", Exits: c.exits}
		if st, e := sgReadProxy(); e != nil {
			return e
		} else if p := st.Effective(); p != nil && p.Policy.Role == domain.ProxyRoleServer {
			conf.Role = "both"
		}
		want = RenderGnbProxyConf(&conf)
		if prev == nil {
			if old == want {
				return nil
			}
			if !absent && old != RenderGnbProxyConf(nil) && old != RenderGnbProxyConf(&domain.PluginProxyConfig{Role: "server"}) {
				return errors.New("驱动已有独立出口配置，请先核对原线路")
			}
			prev = &sgProjection{Before: old, Absent: absent, Applied: sgHash(want), Projected: dir != c.dir}
		}
	} else {
		want = prev.Before
		// A saved server projection cannot grant permission after revocation.
		if want == RenderGnbProxyConf(&domain.PluginProxyConfig{Role: "server"}) {
			st, err := sgReadProxy()
			if err != nil {
				return err
			}
			if eff := st.Effective(); eff == nil || (eff.Policy.Role != domain.ProxyRoleServer && eff.Policy.Role != domain.ProxyRoleBoth) {
				want = RenderGnbProxyConf(nil)
			}
		}
	}
	if prev.Projected && dir == c.dir {
		return errors.New("RECOVERY_REQUIRED：运行目录发生变化")
	}
	if sgHash(old) != prev.Applied && (old != prev.Before || absent != prev.Absent) && (enable || old != want || absent != prev.Absent) {
		return errors.New("RECOVERY_REQUIRED：驱动配置已由其他程序修改")
	}
	if !apply {
		return nil
	}
	if enable && sgHash(want) != prev.Applied {
		return errors.New("出口授权发生变化，请重新预览")
	}
	if enable && c.state.Projection == nil {
		c.state.Projection = prev
		if e = c.save(); e != nil {
			return e
		}
	}
	if old != want || absent != (!enable && prev.Absent) {
		if !enable && prev.Absent {
			e = os.Remove(path)
		} else {
			f, err := os.CreateTemp(dir, ".sg-proxy-")
			if err != nil {
				return err
			}
			defer os.Remove(f.Name())
			_, e = f.WriteString(want)
			if e == nil {
				e = f.Sync()
			}
			e = errors.Join(e, f.Close())
			if e == nil {
				e = os.Rename(f.Name(), path)
			}
		}
		if e != nil {
			return e
		}
		// The managed GNB extension watches both atomic replacement and
		// deletion of proxy.conf. Restarting here would also tear down
		// unrelated flows and requires a bundle on older local installs.
		// ApplyGatewayRouting waits for the matching driver pin generation.

	}
	// Persist the rename/unlink before clearing the journal. Retrying after
	// a failed directory sync must also repeat the barrier.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = errors.Join(d.Sync(), d.Close())
	if err != nil {
		return err
	}
	if !enable {
		c.state.Projection = nil
		return c.save()
	}
	return nil
}

func sgPrefixes() ([]string, error) {
	raw, e := os.ReadFile(ProxyListCachePath(filepath.Join(varDir(), "proxy-lists"), domain.ProxyListInternational))
	if e != nil {
		return nil, errors.New("缺少智能地区地址表，请更新地址表或选择明确的访问范围")
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, e := netip.ParsePrefix(line)
		if e != nil || !p.Addr().Is4() || p.Bits() == 0 || p.Masked() != p {
			return nil, errors.New("智能地区地址表无效")
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, errors.New("智能地区地址表为空")
	}
	return out, nil
}
