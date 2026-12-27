package mobilebridge

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/mynetd/bundle"
	"github.com/mynet-club/mynet_agent/mynetd/embedded"
)

const proxyDomainsURL = "https://ctl.mynet.club/d/plugins/mp/proxy-domains.txt"

var fallbackProxyDomains = []string{
	"google.com", "google", "google.cn", "g.cn", "goog", "pki.goog", "1e100.net",
	"googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com",
	"gmail.com", "googlemail.com", "gvt1.com", "gvt2.com", "gvt3.com", "android.com",
	"googlesource.com", "appspot.com", "recaptcha.net", "withgoogle.com", "googlezip.net",
	"firebaseio.com", "app-measurement.com", "googleadservices.com", "googletagmanager.com",
	"googlesyndication.com", "doubleclick.net", "google-analytics.com",
	"youtube.com", "youtu.be", "yt.be", "youtube-nocookie.com", "ytimg.com", "ggpht.com", "xn--ngstr-lra8j.com",
	"github.com", "githubusercontent.com", "githubassets.com",
	"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
	"anthropic.com", "claude.ai",
	"x.com", "twitter.com", "twimg.com", "t.co",
	"facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com",
	"telegram.org", "t.me", "tdesktop.com",
	"wikipedia.org", "wikimedia.org", "reddit.com", "redd.it",
	"discord.com", "discordapp.com", "cloudflare.com", "1.1.1.1",
	"netflix.com", "nflxvideo.net", "spotify.com", "twitch.tv",
	"docker.com", "docker.io", "npmjs.org", "pypi.org", "golang.org", "pkg.go.dev",
	"medium.com", "substack.com", "huggingface.co", "arxiv.org",
}

type Matcher struct {
	life               sync.Mutex
	fetchMu            sync.Mutex
	mu                 sync.RWMutex
	tasks              *embedded.Tasks
	homeDir            string
	domains            map[string]struct{}
	customProxyDomains map[string]struct{}
	directDomains      map[string]struct{}
}

// NewMatcher loads local policy without scheduling network activity.
func NewMatcher(home string) *Matcher {
	m := &Matcher{homeDir: home}
	m.loadBaseline(nil)
	m.ReloadCustom()
	return m
}

func parseDomainLines(list []string) map[string]struct{} {
	out := make(map[string]struct{}, len(list))
	for _, raw := range list {
		d := strings.TrimSpace(strings.ToLower(raw))
		if idx := strings.IndexByte(d, '#'); idx >= 0 {
			d = strings.TrimSpace(d[:idx])
		}
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d != "" {
			out[d] = struct{}{}
		}
	}
	return out
}

func (m *Matcher) loadBaseline(list []string) {
	next := parseDomainLines(list)
	for _, d := range fallbackProxyDomains {
		next[d] = struct{}{}
	}
	m.mu.Lock()
	m.domains = next
	m.mu.Unlock()
}

func (m *Matcher) InitFromHome(homeDir string) {
	if homeDir == "" {
		return
	}
	m.life.Lock()
	defer m.life.Unlock()
	m.stop()
	tasks := embedded.NewTasks()
	m.mu.Lock()
	m.tasks = tasks
	m.homeDir = homeDir
	m.mu.Unlock()

	cachePath := filepath.Join(homeDir, "var", "proxy", "proxy-domains.txt")
	if raw, err := os.ReadFile(cachePath); err == nil && len(raw) > 64 {
		m.loadBaseline(strings.Split(string(raw), "\n"))
	} else {
		m.loadBaseline(nil)
	}
	m.ReloadCustom()
	tasks.Go(func(ctx context.Context) { m.refreshLoop(ctx, cachePath) })
}

func (m *Matcher) Stop() { m.life.Lock(); defer m.life.Unlock(); m.stop() }
func (m *Matcher) stop() {
	m.mu.Lock()
	tasks := m.tasks
	m.tasks = nil
	m.homeDir = ""
	m.mu.Unlock()
	tasks.Stop()
	m.loadBaseline(nil)
	m.ReloadCustom()
}

func (m *Matcher) ReloadCustom() (customProxyCount, customDirectCount, baselineCount int) {
	m.mu.RLock()
	home, generation := m.homeDir, m.tasks
	m.mu.RUnlock()

	var proxySet, directSet map[string]struct{}
	if home != "" {
		if raw, err := os.ReadFile(filepath.Join(home, "conf", "local", "custom_proxy_domains.txt")); err == nil {
			proxySet = parseDomainLines(strings.Split(string(raw), "\n"))
		}
		if raw, err := os.ReadFile(filepath.Join(home, "conf", "local", "custom_direct_domains.txt")); err == nil {
			directSet = parseDomainLines(strings.Split(string(raw), "\n"))
		}
	}
	if proxySet == nil {
		proxySet = make(map[string]struct{})
	}
	if directSet == nil {
		directSet = make(map[string]struct{})
	}

	m.mu.Lock()
	if generation != m.tasks || home != m.homeDir {
		m.mu.Unlock()
		return
	}
	m.customProxyDomains = proxySet
	m.directDomains = directSet
	customProxyCount = len(m.customProxyDomains)
	customDirectCount = len(m.directDomains)
	baselineCount = len(m.domains)
	m.mu.Unlock()
	return
}

func (m *Matcher) refreshLoop(ctx context.Context, cachePath string) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		if st, err := os.Stat(cachePath); err != nil || time.Since(st.ModTime()) > 12*time.Hour {
			_, _ = m.fetchAndSave(ctx, cachePath)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Matcher) RefreshBaselineNow() (int, error) {
	m.mu.RLock()
	home, tasks := m.homeDir, m.tasks
	m.mu.RUnlock()
	var n int
	var err error
	if !tasks.Do(func(ctx context.Context) {
		n, err = m.fetchAndSave(ctx, filepath.Join(home, "var", "proxy", "proxy-domains.txt"))
	}) {
		return 0, fmt.Errorf("agent not started")
	}
	return n, err
}

func (m *Matcher) fetchAndSave(ctx context.Context, cachePath string) (int, error) {
	m.fetchMu.Lock()
	defer m.fetchMu.Unlock()
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	client := &http.Client{Timeout: 12 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, proxyDomainsURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return 0, err
	}
	lines := strings.Split(string(body), "\n")
	if len(lines) < 20 {
		return 0, fmt.Errorf("proxy-domains.txt too short (%d lines)", len(lines))
	}
	_ = os.MkdirAll(filepath.Dir(cachePath), 0o700)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err := bundle.WriteAtomic(cachePath, body, 0o600); err != nil {
		return 0, err
	}
	m.loadBaseline(lines)
	m.mu.RLock()
	n := len(m.domains)
	m.mu.RUnlock()
	return n, nil
}

func matchDomainSuffix(name string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	cur := name
	for {
		if _, ok := set[cur]; ok {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot == len(cur)-1 {
			break
		}
		cur = cur[dot+1:]
	}
	return false
}

func (m *Matcher) ShouldProxy(qname string) bool {
	name := strings.TrimSpace(strings.ToLower(qname))
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	if matchDomainSuffix(name, m.directDomains) {
		return false
	}
	if matchDomainSuffix(name, m.customProxyDomains) {
		return true
	}
	return matchDomainSuffix(name, m.domains)
}
