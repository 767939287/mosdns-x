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

	"google.golang.org/protobuf/proto"

	"github.com/pmkol/mosdns-x/pkg/matcher/v2data"
)

const DefaultGeoSiteURL = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
const maxGeoSiteSize = 64 << 20

var ErrGeoSiteUpdateInProgress = errors.New("a geosite update is already in progress")

type GeoSite struct {
	path, source    string
	bootstrap       bool
	mu              sync.Mutex
	initial         *geoSiteIndex
	initialMatchers map[string]*MixMatcher[struct{}]
	pendingTemp     string
	closed          bool
	current         atomic.Pointer[geoSiteSnapshot]
}

type geoSiteSnapshot struct {
	index       *geoSiteIndex
	matchers    map[string]*MixMatcher[struct{}]
	lastSuccess *time.Time
	lastError   string
}

type geoSiteIndex struct {
	regions map[string]geoEntryRegion
	path    string
	info    os.FileInfo
}

type geoEntryRegion struct {
	offset, length int64
}

var errGeoSiteIndexStale = errors.New("geosite file changed since it was indexed")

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
		initialMatchers: make(map[string]*MixMatcher[struct{}]),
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

func indexGeoSiteFile(path string) (*geoSiteIndex, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxGeoSiteSize {
		return nil, errors.New("geosite file exceeds 64 MiB")
	}
	regions := make(map[string]geoEntryRegion)
	err = v2data.IndexGeoEntries(f, fi.Size(), func(entry v2data.GeoEntrySpan) error {
		key := strings.ToLower(entry.CountryCode)
		if key == "" {
			return fmt.Errorf("invalid or duplicate geosite category %q", key)
		}
		if _, exists := regions[key]; exists {
			return fmt.Errorf("invalid or duplicate geosite category %q", key)
		}
		regions[key] = geoEntryRegion{offset: entry.Offset, length: entry.Length}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("decode geosite: %w", err)
	}
	if len(regions) == 0 {
		return nil, errors.New("geosite contains no categories")
	}
	return &geoSiteIndex{regions: regions, path: path, info: fi}, nil
}

func (idx *geoSiteIndex) read(category string) ([]byte, error) {
	f, err := os.Open(idx.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() != idx.info.Size() ||
		!fi.ModTime().Equal(idx.info.ModTime()) || !os.SameFile(idx.info, fi) {
		return nil, errGeoSiteIndexStale
	}
	region, exists := idx.regions[category]
	if !exists {
		return nil, fmt.Errorf("geosite category %q does not exist", category)
	}
	b := make([]byte, region.length)
	if _, err := io.ReadFull(io.NewSectionReader(f, region.offset, region.length), b); err != nil {
		return nil, err
	}
	return b, nil
}

// loadIndex indexes g.path, downloading into a temporary file when bootstrap
// is enabled and the file is missing. The returned temporary path is owned by
// the caller.
func (g *GeoSite) loadIndex(ctx context.Context) (*geoSiteIndex, string, error) {
	idx, err := indexGeoSiteFile(g.path)
	if err == nil {
		return idx, "", nil
	}
	if !errors.Is(err, os.ErrNotExist) || !g.bootstrap {
		return nil, "", fmt.Errorf("load geosite %s: %w", g.path, err)
	}
	tmp, err := g.download(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("load geosite %s: %w", g.path, err)
	}
	idx, err = indexGeoSiteFile(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return nil, "", fmt.Errorf("decode geosite %s: %w", g.path, err)
	}
	return idx, tmp, nil
}

func (g *GeoSite) register(ctx context.Context, selector string) (geoSiteMatcher, error) {
	key, negate := normalizeGeoSiteSelector(selector)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return geoSiteMatcher{}, errors.New("geosite updater is closed")
	}
	if snapshot := g.current.Load(); snapshot != nil {
		if _, ok := snapshot.matchers[key]; ok {
			return geoSiteMatcher{key: key, negate: negate}, nil
		}
		idx := snapshot.index
		pending := ""
		if idx == nil {
			var downloaded string
			var err error
			idx, downloaded, err = g.loadIndex(ctx)
			if err != nil {
				return geoSiteMatcher{}, err
			}
			if downloaded != "" {
				pending = downloaded
				defer func() {
					if pending != "" {
						_ = os.Remove(pending)
					}
				}()
			}
		}
		matcher, err := compileGeoSiteIndex(idx, key)
		if errors.Is(err, errGeoSiteIndexStale) {
			idx, err = indexGeoSiteFile(g.path)
			if err == nil {
				matcher, err = compileGeoSiteIndex(idx, key)
			}
		}
		if err != nil {
			return geoSiteMatcher{}, err
		}
		lastSuccess, lastError := snapshot.lastSuccess, snapshot.lastError
		if pending != "" {
			if err := os.Rename(pending, g.path); err != nil {
				return geoSiteMatcher{}, err
			}
			pending = ""
			idx.path = g.path
			now := time.Now().UTC()
			lastSuccess, lastError = &now, ""
		}
		matchers := make(map[string]*MixMatcher[struct{}], len(snapshot.matchers)+1)
		for k, m := range snapshot.matchers {
			matchers[k] = m
		}
		matchers[key] = matcher
		g.current.Store(&geoSiteSnapshot{index: idx, matchers: matchers, lastSuccess: lastSuccess, lastError: lastError})
		return geoSiteMatcher{key: key, negate: negate}, nil
	}
	if g.initial == nil {
		idx, pending, err := g.loadIndex(ctx)
		if err != nil {
			return geoSiteMatcher{}, err
		}
		g.initial = idx
		g.pendingTemp = pending
	}
	if _, ok := g.initialMatchers[key]; !ok {
		matcher, err := compileGeoSiteIndex(g.initial, key)
		if errors.Is(err, errGeoSiteIndexStale) && g.initial.path == g.path && g.pendingTemp == "" {
			reloaded, loadErr := indexGeoSiteFile(g.path)
			if loadErr != nil {
				return geoSiteMatcher{}, loadErr
			}
			g.initial = reloaded
			matcher, err = compileGeoSiteIndex(g.initial, key)
		}
		if err != nil {
			return geoSiteMatcher{}, err
		}
		g.initialMatchers[key] = matcher
	}
	return geoSiteMatcher{key: key, negate: negate}, nil
}

func (g *GeoSite) Seal() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errors.New("geosite updater is closed")
	}
	snapshot := &geoSiteSnapshot{index: g.initial, matchers: g.initialMatchers}
	if g.pendingTemp != "" {
		if err := os.Rename(g.pendingTemp, g.path); err != nil {
			return err
		}
		g.pendingTemp = ""
		if g.initial != nil {
			g.initial.path = g.path
		}
		now := time.Now().UTC()
		snapshot.lastSuccess = &now
	}
	if snapshot.matchers == nil {
		snapshot.matchers = make(map[string]*MixMatcher[struct{}])
	}
	g.current.Store(snapshot)
	g.initial, g.initialMatchers, g.pendingTemp = nil, make(map[string]*MixMatcher[struct{}]), ""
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
				index:       previous.index,
				matchers:    previous.matchers,
				lastSuccess: previous.lastSuccess,
				lastError:   err.Error(),
			})
		}
	}()
	tmp, err := g.download(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
	}()
	idx, err := indexGeoSiteFile(tmp)
	if err != nil {
		return err
	}
	matchers := make(map[string]*MixMatcher[struct{}], len(previous.matchers))
	for key := range previous.matchers {
		matcher, compileErr := compileGeoSiteIndex(idx, key)
		if compileErr != nil {
			return compileErr
		}
		matchers[key] = matcher
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = os.Rename(tmp, g.path); err != nil {
		return err
	}
	tmp = ""
	idx.path = g.path
	now := time.Now().UTC()
	g.current.Store(&geoSiteSnapshot{index: idx, matchers: matchers, lastSuccess: &now})
	return nil
}

func (g *GeoSite) Close() {
	g.mu.Lock()
	g.closed = true
	if g.pendingTemp != "" {
		_ = os.Remove(g.pendingTemp)
		g.pendingTemp = ""
	}
	g.mu.Unlock()
}

func validGeoSiteURL(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil
}

func (g *GeoSite) download(ctx context.Context) (path string, err error) {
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
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			err = requestErr.Err
		}
		return "", fmt.Errorf("download geosite: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download geosite: HTTP %d", resp.StatusCode)
	}
	f, err := os.CreateTemp(filepath.Dir(g.path), ".geosite-*")
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxGeoSiteSize+1))
	if err != nil {
		return "", fmt.Errorf("download geosite: %w", err)
	}
	if n > maxGeoSiteSize {
		return "", errors.New("geosite file exceeds 64 MiB")
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	return f.Name(), nil
}

func compileGeoSiteIndex(idx *geoSiteIndex, selector string) (*MixMatcher[struct{}], error) {
	parts := strings.Split(selector, "@")
	if len(parts) > 1 {
		for _, attr := range parts[1:] {
			if attr == "" {
				return nil, fmt.Errorf("empty attribute in geosite:%s", selector)
			}
		}
	}
	entryBytes, err := idx.read(parts[0])
	if err != nil {
		return nil, err
	}
	entry := new(v2data.GeoSite)
	if err := proto.Unmarshal(entryBytes, entry); err != nil {
		return nil, fmt.Errorf("geosite:%s: %w", selector, err)
	}
	domains := entry.GetDomain()
	if len(parts) > 1 {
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
	return m.source.initialMatchers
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
