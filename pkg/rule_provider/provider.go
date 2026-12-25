package rule_provider

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

const defaultSizeLimit int64 = 64 << 20

type Config struct {
	Type         string              `yaml:"type"`
	Path         string              `yaml:"path"`
	URL          string              `yaml:"url"`
	Interval     int64               `yaml:"interval"`
	Proxy        string              `yaml:"proxy"`
	Behavior     string              `yaml:"behavior"`
	Format       string              `yaml:"format"`
	PathInBundle string              `yaml:"path-in-bundle"`
	SizeLimit    int64               `yaml:"size-limit"` // Zero uses a 64 MiB limit for both source and expanded data.
	Header       map[string][]string `yaml:"header"`
	Payload      []string            `yaml:"payload"`
}

type Manager struct {
	providers map[string]*Provider
	root      *os.Root
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	closed    bool
	wg        sync.WaitGroup
	once      sync.Once
}

type Provider struct {
	manager *Manager
	name    string
	cfg     Config
	limit   int64
	logger  *zap.Logger
	client  *http.Client
	gate    chan struct{}
	rules   atomic.Pointer[RuleSet]
}

func NewManager(logger *zap.Logger, configs map[string]Config) (*Manager, error) {
	if logger == nil {
		logger = zap.NewNop()
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{providers: make(map[string]*Provider), root: root, ctx: ctx, cancel: cancel}
	names := make([]string, 0, len(configs))
	normalized := make(map[string]Config, len(configs))
	for name, cfg := range configs {
		canonical := strings.ToLower(name)
		if _, exists := normalized[canonical]; exists {
			m.Close()
			return nil, fmt.Errorf("rule provider names collide ignoring case: %q", name)
		}
		normalized[canonical] = cfg
		names = append(names, canonical)
	}
	sort.Strings(names)
	paths := make(map[string]string)
	var files []struct {
		name string
		info fs.FileInfo
	}
	for _, name := range names {
		if name == "" || strings.TrimSpace(name) != name {
			m.Close()
			return nil, fmt.Errorf("invalid rule provider name %q", name)
		}
		p, err := m.newProvider(name, logger, normalized[name])
		if err != nil {
			m.Close()
			return nil, fmt.Errorf("rule provider %q: %w", name, err)
		}
		m.providers[name] = p
		if p.cfg.Path != "" {
			if other, ok := paths[p.cfg.Path]; ok {
				m.Close()
				return nil, fmt.Errorf("rule providers %q and %q share path %q", other, name, p.cfg.Path)
			}
			for existing, other := range paths {
				if strings.HasPrefix(p.cfg.Path, existing+string(filepath.Separator)) || strings.HasPrefix(existing, p.cfg.Path+string(filepath.Separator)) {
					m.Close()
					return nil, fmt.Errorf("rule providers %q and %q have overlapping file paths", other, name)
				}
			}
			paths[p.cfg.Path] = name
			if info, err := root.Stat(p.cfg.Path); err == nil {
				for _, prev := range files {
					if os.SameFile(prev.info, info) {
						m.Close()
						return nil, fmt.Errorf("rule providers %q and %q refer to the same file", prev.name, name)
					}
				}
				files = append(files, struct {
					name string
					info fs.FileInfo
				}{name, info})
			}
		}
	}
	for _, name := range names {
		p := m.providers[name]
		if p.cfg.Type == "http" {
			cacheErr := p.loadFile()
			if err := p.Update(ctx); err != nil {
				if cacheErr != nil {
					m.Close()
					return nil, fmt.Errorf("rule provider %q: download failed: %w; cache: %v", name, err, cacheErr)
				}
				p.logger.Warn("rule provider download failed; using valid cache", zap.Error(err))
			}
		} else if err := p.Update(ctx); err != nil {
			m.Close()
			return nil, fmt.Errorf("rule provider %q: %w", name, err)
		}
	}
	for _, p := range m.providers {
		if p.cfg.Interval > 0 && p.cfg.Type != "inline" {
			m.wg.Add(1)
			go p.poll()
		}
	}
	return m, nil
}

func (m *Manager) newProvider(name string, logger *zap.Logger, cfg Config) (*Provider, error) {
	cfg.Type = strings.ToLower(cfg.Type)
	cfg.Behavior = strings.ToLower(cfg.Behavior)
	cfg.Format = strings.ToLower(cfg.Format)
	if cfg.Type == "" {
		switch {
		case cfg.Payload != nil:
			cfg.Type = "inline"
		case cfg.URL != "":
			cfg.Type = "http"
		default:
			cfg.Type = "file"
		}
	}
	if cfg.Format == "" {
		cfg.Format = "yaml"
	}
	if cfg.Behavior != "domain" && cfg.Behavior != "ipcidr" && cfg.Behavior != "classical" {
		return nil, fmt.Errorf("unsupported behavior %q", cfg.Behavior)
	}
	if cfg.Format != "yaml" && cfg.Format != "text" && cfg.Format != "mrs" {
		return nil, fmt.Errorf("unsupported format %q", cfg.Format)
	}
	if cfg.Interval < 0 || cfg.Interval > math.MaxInt64/int64(time.Second) {
		return nil, fmt.Errorf("interval must be a nonnegative number of seconds within duration range")
	}
	if cfg.SizeLimit < 0 || cfg.SizeLimit == math.MaxInt64 {
		return nil, fmt.Errorf("size-limit must be nonnegative and below %d", int64(math.MaxInt64))
	}
	limit := cfg.SizeLimit
	if limit == 0 {
		limit = defaultSizeLimit
	}
	if cfg.PathInBundle != "" && !validBundlePath(cfg.PathInBundle) {
		return nil, fmt.Errorf("invalid path-in-bundle %q", cfg.PathInBundle)
	}
	p := &Provider{manager: m, name: name, cfg: cfg, limit: limit, logger: logger.With(zap.String("rule_provider", name)), gate: make(chan struct{}, 1)}
	client, err := providerHTTPClient(cfg.Proxy)
	if err != nil {
		return nil, err
	}
	p.client = client
	p.cfg.Header = make(map[string][]string, len(cfg.Header))
	for key, values := range cfg.Header {
		for _, value := range values {
			http.Header(p.cfg.Header).Add(key, value)
		}
	}
	p.cfg.Payload = append([]string{}, cfg.Payload...)
	switch cfg.Type {
	case "http":
		u, err := url.Parse(cfg.URL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" {
			return nil, fmt.Errorf("url must be an absolute http(s) URL without userinfo or fragment")
		}
		if cfg.Path == "" {
			digest := sha256.Sum256([]byte(cfg.URL))
			cfg.Path = filepath.Join("rules", hex.EncodeToString(digest[:]))
		}
	case "file":
		if cfg.Path == "" {
			return nil, fmt.Errorf("file provider requires path")
		}
	case "inline":
		if cfg.Path != "" || cfg.PathInBundle != "" || cfg.URL != "" || cfg.Format == "mrs" {
			return nil, fmt.Errorf("inline providers accept yaml/text payload only, without path, url or path-in-bundle")
		}
	default:
		return nil, fmt.Errorf("unsupported type %q", cfg.Type)
	}
	if cfg.Type != "inline" {
		p.cfg.Path, err = normalizeProviderPath(m.root, cfg.Path)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

func providerHTTPClient(proxy string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if proxy != "" && proxy != "DIRECT" {
		u, err := url.Parse(proxy)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h") || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("proxy must be DIRECT or an explicit http(s)/socks5 URL; named proxy groups are not supported")
		}
		transport.Proxy = http.ProxyURL(u)
	}
	return &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("too many rule provider redirects")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return fmt.Errorf("unsupported redirect scheme %q", req.URL.Scheme)
		}
		if req.URL.User != nil {
			return fmt.Errorf("redirect userinfo is not allowed")
		}
		for _, previous := range via {
			if previous.URL.Scheme == "https" && req.URL.Scheme != "https" {
				return fmt.Errorf("HTTPS downgrade redirect is not allowed")
			}
			if !strings.EqualFold(previous.URL.Host, req.URL.Host) {
				for key := range req.Header {
					if !strings.EqualFold(key, "Accept") && !strings.EqualFold(key, "User-Agent") {
						req.Header.Del(key)
					}
				}
			}
		}
		return nil
	}}, nil
}

func normalizeProviderPath(root *os.Root, name string) (string, error) {
	if filepath.IsAbs(name) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		name, err = filepath.Rel(cwd, name)
		if err != nil {
			return "", err
		}
	}
	name = filepath.Clean(name)
	if !filepath.IsLocal(name) || name == "." {
		return "", fmt.Errorf("rule provider path must be inside the working directory: %q", name)
	}
	parts := strings.Split(name, string(filepath.Separator))
	for i := range parts {
		info, err := root.Lstat(filepath.Join(parts[:i+1]...))
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("rule provider path contains a symbolic link: %q", name)
		}
	}
	return name, nil
}

func (m *Manager) Get(name string) *Provider { return m.providers[strings.ToLower(name)] }

func (m *Manager) Close() {
	m.once.Do(func() {
		m.mu.Lock()
		m.closed = true
		m.cancel()
		m.mu.Unlock()
		m.wg.Wait()
		for _, p := range m.providers {
			p.client.CloseIdleConnections()
		}
		m.root.Close()
	})
}

func (p *Provider) Behavior() string { return p.cfg.Behavior }

func (p *Provider) Match(metadata Metadata) bool {
	rules := p.rules.Load()
	return rules != nil && rules.Match(metadata)
}

func (p *Provider) MatchDomain(domain string) bool {
	rules := p.rules.Load()
	return rules != nil && rules.MatchDomain(domain)
}

func (p *Provider) MatchIP(ip netip.Addr) bool {
	rules := p.rules.Load()
	return rules != nil && rules.MatchIP(ip)
}

func (p *Provider) Len() int {
	if rules := p.rules.Load(); rules != nil {
		return rules.Len()
	}
	return 0
}

func (p *Provider) Update(ctx context.Context) error {
	m := p.manager
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return fmt.Errorf("rule provider manager is closed")
	}
	m.wg.Add(1)
	m.mu.Unlock()
	defer m.wg.Done()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	select {
	case p.gate <- struct{}{}:
		defer func() { <-p.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var data []byte
	var err error
	switch p.cfg.Type {
	case "inline":
		if p.cfg.Format == "text" {
			data = []byte(strings.Join(p.cfg.Payload, "\n"))
		} else {
			data, err = yaml.Marshal(struct {
				Payload []string `yaml:"payload"`
			}{p.cfg.Payload})
		}
		if err == nil && int64(len(data)) > p.limit {
			err = fmt.Errorf("inline payload exceeds size-limit %d", p.limit)
		}
	case "file":
		return p.loadFile()
	case "http":
		data, err = p.download(ctx)
	}
	if err != nil {
		return err
	}
	rules, err := p.parse(data)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.cfg.Type == "http" {
		if err := p.persist(data); err != nil {
			return err
		}
	}
	p.rules.Store(rules)
	return nil
}

func (p *Provider) poll() {
	defer p.manager.wg.Done()
	ticker := time.NewTicker(time.Duration(p.cfg.Interval) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.manager.ctx.Done():
			return
		case <-ticker.C:
			if err := p.Update(p.manager.ctx); err != nil && p.manager.ctx.Err() == nil {
				p.logger.Warn("rule provider update failed; retaining previous rules", zap.Error(err))
			}
		}
	}
}

func (p *Provider) loadFile() error {
	info, err := p.manager.root.Stat(p.cfg.Path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("rule provider path is not a regular file")
	}
	// Nonblocking open also covers a regular file being replaced by a FIFO after Stat.
	f, err := p.manager.root.OpenFile(p.cfg.Path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("rule provider path is not a regular file")
	}
	data, err := readLimited(f, p.limit)
	if err != nil {
		return err
	}
	rules, err := p.parse(data)
	if err != nil {
		return err
	}
	p.rules.Store(rules)
	return nil
}

func (p *Provider) download(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.cfg.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header = http.Header(p.cfg.Header).Clone()
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rule provider HTTP status %s", resp.Status)
	}
	if resp.ContentLength > p.limit {
		return nil, fmt.Errorf("rule provider response exceeds size-limit %d", p.limit)
	}
	return readLimited(resp.Body, p.limit)
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("rule provider data exceeds size-limit %d", limit)
	}
	return data, nil
}

func (p *Provider) parse(data []byte) (*RuleSet, error) {
	if p.cfg.PathInBundle != "" {
		var err error
		data, err = extractBundleMember(data, p.cfg.PathInBundle, p.limit)
		if err != nil {
			return nil, err
		}
	}
	return parseWithLimit(p.cfg.Behavior, p.cfg.Format, data, p.limit)
}

func (p *Provider) persist(data []byte) error {
	root := p.manager.root
	dir := filepath.Dir(p.cfg.Path)
	if err := root.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".rule-provider-"+hex.EncodeToString(random[:]))
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	_, writeErr := f.Write(data)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return root.Rename(tmp, p.cfg.Path)
}

func validBundlePath(name string) bool {
	return name != "" && name != "." && fs.ValidPath(name) && !strings.Contains(name, "\\") && path.Clean(name) == name
}

func validateZIPDirectory(data []byte) error {
	if len(data) < 22 {
		return fmt.Errorf("truncated ZIP directory")
	}
	end := len(data) - 22
	eocd := data[end:]
	if binary.LittleEndian.Uint32(eocd) != 0x06054b50 || binary.LittleEndian.Uint16(eocd[20:]) != 0 {
		return fmt.Errorf("ZIP comments and ZIP64 archives are not supported")
	}
	count := int(binary.LittleEndian.Uint16(eocd[10:]))
	if binary.LittleEndian.Uint16(eocd[4:]) != 0 || binary.LittleEndian.Uint16(eocd[6:]) != 0 || int(binary.LittleEndian.Uint16(eocd[8:])) != count || count > 10000 {
		return fmt.Errorf("invalid ZIP disk or member count")
	}
	size := uint64(binary.LittleEndian.Uint32(eocd[12:]))
	offset := uint64(binary.LittleEndian.Uint32(eocd[16:]))
	if size > 4<<20 || offset+size != uint64(end) {
		return fmt.Errorf("ZIP directory exceeds limit or has unsupported layout")
	}
	directory := data[int(offset):end]
	actual := 0
	for len(directory) > 0 {
		if len(directory) < 46 || binary.LittleEndian.Uint32(directory) != 0x02014b50 {
			return fmt.Errorf("invalid ZIP directory record")
		}
		length := 46 + int(binary.LittleEndian.Uint16(directory[28:])) + int(binary.LittleEndian.Uint16(directory[30:])) + int(binary.LittleEndian.Uint16(directory[32:]))
		if length > len(directory) || binary.LittleEndian.Uint16(directory[34:]) != 0 || binary.LittleEndian.Uint32(directory[20:]) == 0xffffffff || binary.LittleEndian.Uint32(directory[24:]) == 0xffffffff || binary.LittleEndian.Uint32(directory[42:]) == 0xffffffff {
			return fmt.Errorf("truncated ZIP entry or unsupported ZIP64 layout")
		}
		actual++
		if actual > 10000 {
			return fmt.Errorf("bundle contains too many members")
		}
		directory = directory[length:]
	}
	if actual != count {
		return fmt.Errorf("ZIP directory member count mismatch")
	}
	return nil
}

func extractBundleMember(data []byte, member string, limit int64) ([]byte, error) {
	if len(data) >= 4 && bytes.Equal(data[:4], []byte{'P', 'K', 3, 4}) {
		if err := validateZIPDirectory(data); err != nil {
			return nil, err
		}
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, err
		}
		if len(z.File) > 10000 {
			return nil, fmt.Errorf("bundle contains too many members")
		}
		var selected *zip.File
		for _, entry := range z.File {
			if entry.Name != member {
				continue
			}
			if selected != nil || !entry.Mode().IsRegular() {
				return nil, fmt.Errorf("bundle member %q is duplicated or not a regular file", member)
			}
			selected = entry
		}
		if selected == nil {
			return nil, fmt.Errorf("bundle member %q not found", member)
		}
		if selected.UncompressedSize64 > uint64(limit) {
			return nil, fmt.Errorf("bundle member exceeds size-limit %d", limit)
		}
		r, err := selected.Open()
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return readLimited(r, limit)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("path-in-bundle requires a zip or tar.gz archive: %w", err)
	}
	defer gz.Close()
	// Bound the entire expanded stream, including skipped members and tar metadata.
	expanded, err := readLimited(gz, limit)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(bytes.NewReader(expanded))
	var selected []byte
	found := false
	for count := 0; ; count++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if count >= 10000 {
			return nil, fmt.Errorf("bundle contains too many members")
		}
		if h.Name != member {
			continue
		}
		if found || (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA) {
			return nil, fmt.Errorf("bundle member %q is duplicated or not a regular file", member)
		}
		found = true
		selected, err = readLimited(tr, limit)
		if err != nil {
			return nil, err
		}
	}
	if !found {
		return nil, fmt.Errorf("bundle member %q not found", member)
	}
	return selected, nil
}
