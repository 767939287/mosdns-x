package domain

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

	"github.com/pmkol/mosdns-x/pkg/matcher/v2data"
)

const DefaultGeoSiteURL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
const maxGeoSiteSize = 64 << 20

var ErrGeoSiteUpdateInProgress = errors.New("a geosite update is already in progress")

type GeoSite struct {
	path, source string
	bootstrap    bool
	mu           sync.Mutex
	initialData  map[string][]*v2data.Domain
	initialBytes []byte
	initial      map[string]*MixMatcher[struct{}]
	closed       bool
	current      atomic.Pointer[geoSiteSnapshot]
}

type geoSiteSnapshot struct {
	data        map[string][]*v2data.Domain
	matchers    map[string]*MixMatcher[struct{}]
	lastSuccess *time.Time
	lastError   string
}

func NewGeoSite(path, source string, autoUpdate bool) (*GeoSite, error) {
	bootstrap := autoUpdate || source != ""
	if path == "" {
		path = "geosite.dat"
	}
	if source == "" {
		source = DefaultGeoSiteURL
	}
	u, err := url.Parse(source)
	if err != nil || !validGeoSiteURL(u) {
		return nil, errors.New("geox-url.geosite must be an HTTP(S) URL without credentials")
	}
	return &GeoSite{
		path: path, source: source, bootstrap: bootstrap,
		initial: make(map[string]*MixMatcher[struct{}]),
	}, nil
}

func normalizeGeoSiteSelector(selector string) (key string, negate bool) {
	selector = strings.TrimSpace(selector)
	key, negate = strings.CutPrefix(selector, "!")
	parts := strings.Split(strings.ToLower(key), "@")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return strings.Join(parts, "@"), negate
}

func (g *GeoSite) loadData(ctx context.Context) (map[string][]*v2data.Domain, []byte, error) {
	f, err := os.Open(g.path)
	if err == nil {
		b, readErr := readGeoSite(f)
		_ = f.Close()
		if readErr != nil {
			return nil, nil, fmt.Errorf("load geosite %s: %w", g.path, readErr)
		}
		data, decodeErr := indexGeoSite(b)
		if decodeErr != nil {
			return nil, nil, fmt.Errorf("decode geosite %s: %w", g.path, decodeErr)
		}
		return data, nil, nil
	}
	if !errors.Is(err, os.ErrNotExist) || !g.bootstrap {
		return nil, nil, fmt.Errorf("load geosite %s: %w", g.path, err)
	}
	b, err := g.download(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("load geosite %s: %w", g.path, err)
	}
	data, err := indexGeoSite(b)
	if err != nil {
		return nil, nil, fmt.Errorf("decode geosite %s: %w", g.path, err)
	}
	return data, b, nil
}

func (g *GeoSite) register(ctx context.Context, selector string) (geoSiteMatcher, error) {
	key, negate := normalizeGeoSiteSelector(selector)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return geoSiteMatcher{}, errors.New("geosite updater is closed")
	}
	if snapshot := g.current.Load(); snapshot != nil {
		if _, ok := snapshot.matchers[key]; !ok {
			data := snapshot.data
			var downloaded []byte
			if data == nil {
				var err error
				data, downloaded, err = g.loadData(ctx)
				if err != nil {
					return geoSiteMatcher{}, err
				}
			}
			matcher, err := compileGeoSite(data, key)
			if err != nil {
				return geoSiteMatcher{}, err
			}
			lastSuccess, lastError := snapshot.lastSuccess, snapshot.lastError
			if downloaded != nil {
				if err := g.persist(downloaded); err != nil {
					return geoSiteMatcher{}, err
				}
				now := time.Now().UTC()
				lastSuccess, lastError = &now, ""
			}
			matchers := make(map[string]*MixMatcher[struct{}], len(snapshot.matchers)+1)
			for k, matcher := range snapshot.matchers {
				matchers[k] = matcher
			}
			matchers[key] = matcher
			g.current.Store(&geoSiteSnapshot{data: data, matchers: matchers, lastSuccess: lastSuccess, lastError: lastError})
		}
		return geoSiteMatcher{key: key, negate: negate}, nil
	}
	if g.initialData == nil {
		data, downloaded, err := g.loadData(ctx)
		if err != nil {
			return geoSiteMatcher{}, err
		}
		g.initialData = data
		g.initialBytes = downloaded
	}
	if _, ok := g.initial[key]; !ok {
		matcher, err := compileGeoSite(g.initialData, key)
		if err != nil {
			return geoSiteMatcher{}, err
		}
		g.initial[key] = matcher
	}
	return geoSiteMatcher{key: key, negate: negate}, nil
}

func (g *GeoSite) Seal() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("geosite updater is closed")
	}
	snapshot := &geoSiteSnapshot{data: g.initialData, matchers: g.initial}
	if g.initialBytes != nil {
		if err := g.persist(g.initialBytes); err != nil {
			return err
		}
		now := time.Now().UTC()
		snapshot.lastSuccess = &now
	}
	g.current.Store(snapshot)
	g.initialData, g.initialBytes, g.initial = nil, nil, nil
	return nil
}

func (g *GeoSite) Status() (path string, selectors []string, lastSuccess string, lastError string) {
	s := g.current.Load()
	if s == nil {
		return g.path, []string{}, "", ""
	}
	selectors = make([]string, 0, len(s.matchers))
	for key := range s.matchers {
		selectors = append(selectors, key)
	}
	slices.Sort(selectors)
	if s.lastSuccess != nil {
		lastSuccess = s.lastSuccess.Format(time.RFC3339)
	}
	return g.path, selectors, lastSuccess, s.lastError
}

func (g *GeoSite) Update(ctx context.Context) (err error) {
	if !g.mu.TryLock() {
		return ErrGeoSiteUpdateInProgress
	}
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("geosite updater is closed")
	}
	previous := g.current.Load()
	if previous == nil {
		return errors.New("geosite is not initialized")
	}
	defer func() {
		if err != nil {
			g.current.Store(&geoSiteSnapshot{
				data:        previous.data,
				matchers:    previous.matchers,
				lastSuccess: previous.lastSuccess,
				lastError:   err.Error(),
			})
		}
	}()
	b, err := g.download(ctx)
	if err != nil {
		return err
	}
	data, err := indexGeoSite(b)
	if err != nil {
		return err
	}
	matchers := make(map[string]*MixMatcher[struct{}], len(previous.matchers))
	for key := range previous.matchers {
		matcher, err := compileGeoSite(data, key)
		if err != nil {
			return err
		}
		matchers[key] = matcher
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = g.persist(b); err != nil {
		return err
	}
	now := time.Now().UTC()
	g.current.Store(&geoSiteSnapshot{data: data, matchers: matchers, lastSuccess: &now})
	return nil
}

func (g *GeoSite) Close() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

func validGeoSiteURL(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil
}

func (g *GeoSite) download(ctx context.Context) ([]byte, error) {
	client := &http.Client{
		Timeout: 45 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			source := via[0].URL
			host := strings.TrimSuffix(strings.ToLower(req.URL.Hostname()), ".")
			ip, _ := netip.ParseAddr(host)
			ip = ip.Unmap().WithZone("")
			if len(via) >= 10 || !validGeoSiteURL(req.URL) ||
				(source.Scheme == "https" && req.URL.Scheme != "https") ||
				host == "localhost" || strings.HasSuffix(host, ".localhost") ||
				ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				return errors.New("disallowed geosite download redirect")
			}
			if !strings.EqualFold(source.Host, req.URL.Host) &&
				!(source.Host == "github.com" && host == "release-assets.githubusercontent.com" && req.URL.Port() == "") {
				return errors.New("disallowed geosite download redirect host")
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
		return nil, fmt.Errorf("download geosite: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download geosite: HTTP %d", resp.StatusCode)
	}
	return readGeoSite(resp.Body)
}

func readGeoSite(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxGeoSiteSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxGeoSiteSize {
		return nil, errors.New("geosite file exceeds 64 MiB")
	}
	return b, nil
}

func (g *GeoSite) persist(b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(g.path), ".geosite-*")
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

func indexGeoSite(b []byte) (map[string][]*v2data.Domain, error) {
	list, err := LoadGeoSiteList(b)
	if err != nil {
		return nil, fmt.Errorf("decode geosite: %w", err)
	}
	if len(list.GetEntry()) == 0 {
		return nil, errors.New("geosite contains no categories")
	}
	data := make(map[string][]*v2data.Domain, len(list.GetEntry()))
	for _, entry := range list.GetEntry() {
		key := strings.ToLower(entry.GetCountryCode())
		if _, exists := data[key]; key == "" || exists {
			return nil, fmt.Errorf("invalid or duplicate geosite category %q", key)
		}
		data[key] = entry.GetDomain()
	}
	return data, nil
}

func compileGeoSite(data map[string][]*v2data.Domain, selector string) (*MixMatcher[struct{}], error) {
	parts := strings.Split(selector, "@")
	domains, exists := data[parts[0]]
	if !exists {
		return nil, fmt.Errorf("geosite category %q does not exist", parts[0])
	}
	if len(parts) > 1 {
		for _, attr := range parts[1:] {
			if attr == "" {
				return nil, fmt.Errorf("empty attribute in geosite:%s", selector)
			}
		}
		selected := make([]*v2data.Domain, 0, len(domains))
		for _, d := range domains {
			if hasGeoSiteAttrs(d, parts[1:]) {
				selected = append(selected, d)
			}
		}
		domains = selected
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("geosite:%s contains no domains", selector)
	}
	for _, d := range domains {
		value := d.GetValue()
		if value == "" || (d.GetType() != v2data.Domain_Regex && strings.TrimSpace(NormalizeDomain(value)) == "") {
			return nil, fmt.Errorf("empty domain rule in geosite:%s", selector)
		}
	}
	m, err := BuildDomainMatcher(domains, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("geosite:%s: %w", selector, err)
	}
	return m, nil
}

func hasGeoSiteAttrs(d *v2data.Domain, attrs []string) bool {
	for _, name := range attrs {
		found := false
		for _, attr := range d.GetAttribute() {
			if strings.EqualFold(attr.GetKey(), name) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

type geoSiteMatcher struct {
	key    string
	negate bool
}

type geoSiteMatcherGroup struct {
	source   *GeoSite
	matchers []geoSiteMatcher
}

func (m geoSiteMatcherGroup) current() map[string]*MixMatcher[struct{}] {
	if s := m.source.current.Load(); s != nil {
		return s.matchers
	}
	return m.source.initial
}

func (m geoSiteMatcherGroup) Match(s string) (struct{}, bool) {
	snapshot := m.current()
	for _, selector := range m.matchers {
		matcher := snapshot[selector.key]
		if matcher == nil {
			continue
		}
		if _, ok := matcher.Match(s); ok != selector.negate {
			return struct{}{}, true
		}
	}
	return struct{}{}, false
}

func (m geoSiteMatcherGroup) Len() int {
	snapshot := m.current()
	n := 0
	for _, selector := range m.matchers {
		if matcher := snapshot[selector.key]; matcher != nil {
			n += matcher.Len()
		}
	}
	return n
}
