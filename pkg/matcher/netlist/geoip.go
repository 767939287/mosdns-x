package netlist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/pmkol/mosdns-x/pkg/matcher/v2data"
)

const DefaultGeoIPURL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat"
const maxGeoIPSize = 64 << 20

var ErrGeoIPUpdateInProgress = errors.New("a geoip update is already in progress")

type GeoIP struct {
	path, source string
	bootstrap    bool
	mu           sync.Mutex
	closed       bool
	current      atomic.Pointer[geoIPSnapshot]
	matchers     map[*GeoIPMatcher]struct{}
}

type geoIPSnapshot struct {
	categories  []string
	lastSuccess *time.Time
	lastError   string
}

func NewGeoIP(path, source string, autoUpdate bool) (*GeoIP, error) {
	bootstrap := autoUpdate || source != ""
	if path == "" {
		path = "geoip.dat"
	}
	if source == "" {
		source = DefaultGeoIPURL
	}
	u, err := url.Parse(source)
	if err != nil || !validGeoIPURL(u) {
		return nil, errors.New("geox-url.geoip must be an HTTP(S) URL without credentials")
	}
	g := &GeoIP{path: path, source: source, bootstrap: bootstrap}
	snapshot, err := g.loadInitial(context.Background())
	if err != nil {
		return nil, err
	}
	g.current.Store(snapshot)
	return g, nil
}

func (g *GeoIP) loadInitial(ctx context.Context) (*geoIPSnapshot, error) {
	b, err := os.ReadFile(g.path)
	if err == nil {
		categories, decodeErr := indexGeoIP(b)
		if decodeErr != nil {
			return nil, fmt.Errorf("decode geoip %s: %w", g.path, decodeErr)
		}
		return &geoIPSnapshot{categories: categories}, nil
	}
	if !errors.Is(err, os.ErrNotExist) || !g.bootstrap {
		return nil, fmt.Errorf("load geoip %s: %w", g.path, err)
	}
	categories, b, err := g.fetch(ctx)
	if err != nil {
		return nil, fmt.Errorf("load geoip %s: %w", g.path, err)
	}
	if err := g.persist(b); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	return &geoIPSnapshot{categories: categories, lastSuccess: &now}, nil
}

func (g *GeoIP) fetch(ctx context.Context) ([]string, []byte, error) {
	b, err := g.download(ctx)
	if err != nil {
		return nil, nil, err
	}
	categories, err := indexGeoIP(b)
	if err != nil {
		return nil, nil, err
	}
	return categories, b, nil
}

func (g *GeoIP) Status() (path string, categories []string, lastSuccess string, lastError string) {
	s := g.current.Load()
	if s == nil {
		return g.path, []string{}, "", ""
	}
	categories = append([]string(nil), s.categories...)
	if s.lastSuccess != nil {
		lastSuccess = s.lastSuccess.Format(time.RFC3339)
	}
	return g.path, categories, lastSuccess, s.lastError
}

func (g *GeoIP) Update(ctx context.Context) (err error) {
	if !g.mu.TryLock() {
		return ErrGeoIPUpdateInProgress
	}
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("geoip updater is closed")
	}
	previous := g.current.Load()
	if previous == nil {
		return errors.New("geoip is not initialized")
	}
	defer func() {
		if err != nil {
			g.current.Store(&geoIPSnapshot{
				categories:  previous.categories,
				lastSuccess: previous.lastSuccess,
				lastError:   err.Error(),
			})
		}
	}()
	categories, b, err := g.fetch(ctx)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	matchers := make(map[*GeoIPMatcher]*List, len(g.matchers))
	for matcher := range g.matchers {
		if err = ctx.Err(); err != nil {
			return err
		}
		list, parseErr := ParseV2rayIPDat(b, matcher.tags)
		if parseErr != nil {
			return fmt.Errorf("update geoip categories %q: %w", matcher.tags, parseErr)
		}
		matchers[matcher] = list
	}
	if err = g.persist(b); err != nil {
		return err
	}
	for matcher, list := range matchers {
		matcher.current.Store(list)
	}
	now := time.Now().UTC()
	g.current.Store(&geoIPSnapshot{categories: categories, lastSuccess: &now})
	return nil
}

func (g *GeoIP) Close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

func normalizeGeoIPTags(tags []string) ([]string, error) {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		for _, part := range strings.Split(raw, ",") {
			tag := strings.ToLower(strings.TrimSpace(part))
			if tag == "" {
				return nil, errors.New("geoip category is empty")
			}
			if _, ok := seen[tag]; ok {
				continue
			}
			seen[tag] = struct{}{}
			out = append(out, tag)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("geoip requires at least one category")
	}
	return out, nil
}

func (g *GeoIP) NewMatcher(tags []string) (*GeoIPMatcher, error) {
	normalized, err := normalizeGeoIPTags(tags)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, errors.New("geoip updater is closed")
	}
	b, err := os.ReadFile(g.path)
	if err != nil {
		return nil, fmt.Errorf("load geoip %s: %w", g.path, err)
	}
	joined := strings.Join(normalized, ",")
	list, err := ParseV2rayIPDat(b, joined)
	if err != nil {
		return nil, fmt.Errorf("load geoip categories %q: %w", joined, err)
	}
	matcher := &GeoIPMatcher{source: g, tags: joined}
	matcher.current.Store(list)
	if g.matchers == nil {
		g.matchers = make(map[*GeoIPMatcher]struct{})
	}
	g.matchers[matcher] = struct{}{}
	return matcher, nil
}

type GeoIPMatcher struct {
	source  *GeoIP
	tags    string
	current atomic.Pointer[List]
}

func (m *GeoIPMatcher) Match(addr netip.Addr) (bool, error) {
	list := m.current.Load()
	if list == nil {
		return false, errors.New("geoip matcher is not initialized")
	}
	return list.Match(addr)
}

func (m *GeoIPMatcher) Len() int {
	if list := m.current.Load(); list != nil {
		return list.Len()
	}
	return 0
}

func (m *GeoIPMatcher) Close() error {
	m.source.mu.Lock()
	delete(m.source.matchers, m)
	m.source.mu.Unlock()
	return nil
}

func geoIPURLAuthority(u *url.URL) string {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	if port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		return host
	}
	return host + ":" + port
}

func geoIPRedirectAllowed(source, dest *url.URL) bool {
	sourceAuthority := geoIPURLAuthority(source)
	destAuthority := geoIPURLAuthority(dest)
	return strings.EqualFold(sourceAuthority, destAuthority) ||
		(sourceAuthority == "github.com" && destAuthority == "release-assets.githubusercontent.com")
}

func validGeoIPURL(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil
}

func (g *GeoIP) download(ctx context.Context) ([]byte, error) {
	client := &http.Client{
		Timeout: 45 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			source := via[0].URL
			host := strings.TrimSuffix(strings.ToLower(req.URL.Hostname()), ".")
			ip, _ := netip.ParseAddr(host)
			ip = ip.Unmap().WithZone("")
			if len(via) >= 10 || !validGeoIPURL(req.URL) ||
				(source.Scheme == "https" && req.URL.Scheme != "https") ||
				host == "localhost" || strings.HasSuffix(host, ".localhost") ||
				ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				return errors.New("disallowed geoip download redirect")
			}
			if !geoIPRedirectAllowed(source, req.URL) {
				return errors.New("disallowed geoip download redirect host")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.source, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			err = requestErr.Err
		}
		return nil, fmt.Errorf("download geoip: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download geoip: HTTP %d", resp.StatusCode)
	}
	return readGeoIP(resp.Body)
}

func readGeoIP(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxGeoIPSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxGeoIPSize {
		return nil, errors.New("geoip file exceeds 64 MiB")
	}
	return b, nil
}

func (g *GeoIP) persist(b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(g.path), ".geoip-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), g.path)
}

func indexGeoIP(b []byte) ([]string, error) {
	seen := make(map[string]struct{})
	categories := make([]string, 0)
	err := v2data.WalkGeoEntries(b, func(code string, raw []byte) error {
		key := strings.ToLower(strings.TrimSpace(code))
		if key == "" {
			return errors.New("empty geoip category")
		}
		if _, exists := seen[key]; exists {
			return fmt.Errorf("duplicate geoip category %q", key)
		}
		seen[key] = struct{}{}
		entry := new(v2data.GeoIP)
		if err := proto.Unmarshal(raw, entry); err != nil {
			return fmt.Errorf("geoip category %q: %w", key, err)
		}
		for i, cidr := range entry.GetCidr() {
			ip, ok := netip.AddrFromSlice(cidr.GetIp())
			if !ok {
				return fmt.Errorf("geoip category %q: invalid ip data at index #%d: %s", key, i, cidr.GetIp())
			}
			prefix := netip.PrefixFrom(ip, int(cidr.GetPrefix()))
			if !prefix.IsValid() {
				return fmt.Errorf("geoip category %q: invalid cidr data at index #%d: %s", key, i, cidr.String())
			}
		}
		categories = append(categories, key)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("decode geoip: %w", err)
	}
	if len(categories) == 0 {
		return nil, errors.New("geoip contains no categories")
	}
	slices.Sort(categories)
	return categories, nil
}
