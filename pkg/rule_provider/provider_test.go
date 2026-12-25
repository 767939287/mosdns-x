package rule_provider

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"gopkg.in/yaml.v3"
)

func providerTestDir(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
}

func providerTestManager(t *testing.T, configs map[string]Config) *Manager {
	t.Helper()
	m, err := NewManager(nil, configs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func waitProvider(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.NewTimer(4 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for !condition() {
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatal("provider condition did not become true")
		}
	}
}

func TestProviderInlineAndConfig(t *testing.T) {
	providerTestDir(t)
	var cfg Config
	if err := yaml.Unmarshal([]byte("type: inline\nbehavior: domain\ninterval: 0\nsize-limit: 1000\nheader:\n  X-Test: [one, two]\npayload: ['example.com']\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	m := providerTestManager(t, map[string]Config{"domains": cfg, "ips": {Type: "inline", Behavior: "ipcidr", Payload: []string{"192.0.2.0/24"}}})
	p := m.Get("domains")
	if p == nil || m.Get("DOMAINS") != p || p.Behavior() != "domain" || p.Len() != 1 || !p.MatchDomain("example.com") || !p.Match(Metadata{Domains: []string{"example.com"}}) {
		t.Fatal("inline domain provider did not match")
	}
	if !m.Get("ips").MatchIP(netip.MustParseAddr("192.0.2.1")) || m.Get("missing") != nil {
		t.Fatal("inline IP provider did not match")
	}
	m.Close()
	m.Close()
	if err := p.Update(context.Background()); err == nil {
		t.Fatal("closed provider accepted update")
	}
}

func TestProviderHTTPPreservesCacheAndRules(t *testing.T) {
	providerTestDir(t)
	var mode atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer example" || strings.Join(r.Header.Values("X-Test"), ",") != "one,two" {
			t.Error("configured headers not sent")
		}
		switch mode.Load() {
		case 1:
			fmt.Fprint(w, "not: a payload")
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 3:
			fmt.Fprint(w, strings.Repeat("x", 1025))
		default:
			fmt.Fprint(w, "payload: [example.com]\n")
		}
	}))
	defer server.Close()
	cfg := Config{Type: "http", URL: server.URL, Behavior: "domain", SizeLimit: 1024, Header: map[string][]string{"authorization": {"Bearer example"}, "X-Test": {"one", "two"}}}
	m := providerTestManager(t, map[string]Config{"remote": cfg})
	p := m.Get("remote")
	if !strings.HasPrefix(p.cfg.Path, "rules/") || !p.MatchDomain("example.com") {
		t.Fatal("default cache path or initial match failed")
	}
	initial, err := os.ReadFile(p.cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range []int32{1, 2, 3} {
		mode.Store(failure)
		if err := p.Update(context.Background()); err == nil {
			t.Fatalf("mode %d unexpectedly succeeded", failure)
		}
		retained, err := os.ReadFile(p.cfg.Path)
		if err != nil || !bytes.Equal(initial, retained) || !p.MatchDomain("example.com") {
			t.Fatalf("mode %d did not retain old cache and rules", failure)
		}
	}
	m.Close()
	mode.Store(2)
	cached := providerTestManager(t, map[string]Config{"remote": cfg})
	if !cached.Get("remote").MatchDomain("example.com") {
		t.Fatal("startup did not use valid cache after download failure")
	}
	if err := os.WriteFile(p.cfg.Path, []byte("broken: cache"), 0o600); err != nil {
		t.Fatal(err)
	}
	if broken, err := NewManager(nil, map[string]Config{"remote": cfg}); err == nil {
		broken.Close()
		t.Fatal("startup accepted invalid cache with failed download")
	}
}

func TestProviderPeriodicHTTPAndCloseCancellation(t *testing.T) {
	providerTestDir(t)
	var requests atomic.Int32
	started := make(chan struct{})
	finished := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch requests.Add(1) {
		case 1:
			fmt.Fprint(w, "payload: [initial.example]\n")
		case 2:
			fmt.Fprint(w, "payload: [updated.example]\n")
		default:
			close(started)
			<-r.Context().Done()
			close(finished)
		}
	}))
	defer server.Close()
	m := providerTestManager(t, map[string]Config{"remote": {Type: "http", URL: server.URL, Behavior: "domain", Interval: 1}})
	p := m.Get("remote")
	waitProvider(t, func() bool { return p.MatchDomain("updated.example") })
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("periodic download did not start")
	}
	closed := make(chan struct{})
	go func() { m.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel and wait for background update")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("server did not observe request cancellation")
	}
	if !p.MatchDomain("updated.example") {
		t.Fatal("canceled update lost old matcher")
	}
}

func TestProviderFileReload(t *testing.T) {
	providerTestDir(t)
	if err := os.WriteFile("rules.yaml", []byte("payload: [initial.example]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := providerTestManager(t, map[string]Config{"file": {Type: "file", Path: "rules.yaml", Behavior: "domain", Interval: 1}})
	p := m.Get("file")
	if err := os.WriteFile("rules.yaml", []byte("payload: [updated.example]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitProvider(t, func() bool { return p.MatchDomain("updated.example") })
	if err := os.WriteFile("rules.yaml", []byte("bad: invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.Update(context.Background()); err == nil || !p.MatchDomain("updated.example") {
		t.Fatal("file parse failure did not preserve old rules")
	}
}

func TestProviderPathsAndConfiguration(t *testing.T) {
	providerTestDir(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "outside.yaml"), []byte("payload: [outside.example]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, "escape"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("local.yaml", []byte("payload: [local.example]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link("local.yaml", "alias.yaml"); err != nil {
		t.Fatal(err)
	}
	cases := map[string]map[string]Config{
		"parent":            {"p": {Type: "file", Path: "../outside.yaml", Behavior: "domain"}},
		"absolute":          {"p": {Type: "file", Path: filepath.Join(outside, "outside.yaml"), Behavior: "domain"}},
		"symlink":           {"p": {Type: "file", Path: "escape/outside.yaml", Behavior: "domain"}},
		"cache-symlink":     {"p": {Type: "http", URL: "http://127.0.0.1:1", Path: "escape/cache.yaml", Behavior: "domain"}},
		"duplicate-path":    {"a": {Type: "file", Path: "local.yaml", Behavior: "domain"}, "b": {Type: "file", Path: "./local.yaml", Behavior: "domain"}},
		"hardlink":          {"a": {Type: "file", Path: "local.yaml", Behavior: "domain"}, "b": {Type: "file", Path: "alias.yaml", Behavior: "domain"}},
		"named-proxy":       {"p": {Type: "inline", Behavior: "domain", Proxy: "my-policy", Payload: []string{}}},
		"negative-limit":    {"p": {Type: "inline", Behavior: "domain", SizeLimit: -1}},
		"negative-interval": {"p": {Type: "inline", Behavior: "domain", Interval: -1}},
		"bad-behavior":      {"p": {Type: "inline", Behavior: "unknown"}},
		"bad-format":        {"p": {Type: "inline", Behavior: "domain", Format: "unknown"}},
		"bad-bundle-path":   {"p": {Type: "file", Path: "local.yaml", Behavior: "domain", PathInBundle: "../rules.yaml"}},
		"case-collision":    {"Google": {Type: "inline", Behavior: "domain"}, "google": {Type: "inline", Behavior: "domain"}},
		"blank-name":        {"": {Type: "inline", Behavior: "domain"}},
	}
	for name, configs := range cases {
		t.Run(name, func(t *testing.T) {
			if m, err := NewManager(nil, configs); err == nil {
				m.Close()
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestProviderExplicitProxyAndDirect(t *testing.T) {
	providerTestDir(t)
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Host != "rules.invalid" {
			t.Errorf("proxy received wrong target %s", r.URL)
		}
		fmt.Fprint(w, "payload: [proxy.example]")
	}))
	defer proxy.Close()
	m := providerTestManager(t, map[string]Config{"proxy": {Type: "http", URL: "http://rules.invalid/list", Proxy: proxy.URL, Behavior: "domain"}})
	if hits.Load() != 1 || !m.Get("proxy").MatchDomain("proxy.example") {
		t.Fatal("explicit HTTP proxy was not used")
	}
	t.Setenv("HTTP_PROXY", proxy.URL)
	for _, value := range []string{"", "DIRECT"} {
		client, err := providerHTTPClient(value)
		if err != nil {
			t.Fatal(err)
		}
		if client.Transport.(*http.Transport).Proxy != nil {
			t.Fatal("direct client inherited environment proxy")
		}
		client.CloseIdleConnections()
	}
	for _, value := range []string{"https://proxy.example:443", "socks5://proxy.example:1080"} {
		client, err := providerHTTPClient(value)
		if err != nil {
			t.Fatal(err)
		}
		client.CloseIdleConnections()
	}
}

func TestProviderRedirectCredentialsAndDowngrade(t *testing.T) {
	providerTestDir(t)
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-API-Key") != "")
		fmt.Fprint(w, "payload: [redirect.example]")
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer origin.Close()
	m := providerTestManager(t, map[string]Config{"redirect": {Type: "http", URL: origin.URL, Behavior: "domain", Header: map[string][]string{"Authorization": {"Bearer secret"}, "Cookie": {"secret=value"}, "X-API-Key": {"secret-key"}}}})
	if leaked.Load() || !m.Get("redirect").MatchDomain("redirect.example") {
		t.Fatal("redirect leaked credentials or did not load rules")
	}
	client, err := providerHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	req, _ := http.NewRequest(http.MethodGet, target.URL, nil)
	previous, _ := http.NewRequest(http.MethodGet, "https://example.com/rules", nil)
	if err := client.CheckRedirect(req, []*http.Request{previous}); err == nil {
		t.Fatal("HTTPS downgrade redirect accepted")
	}
	if err := client.CheckRedirect(req, make([]*http.Request, 10)); err == nil {
		t.Fatal("excessive redirects accepted")
	}
}

func makeProviderZip(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	for _, entry := range entries {
		f, err := w.Create(entry[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(entry[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func TestProviderBundleExtraction(t *testing.T) {
	providerTestDir(t)
	payload := "payload: [bundle.example]"
	data := makeProviderZip(t, [][2]string{{"../ignored", "untrusted"}, {"nested/list.yaml", payload}})
	if err := os.WriteFile("rules.zip", data, 0o600); err != nil {
		t.Fatal(err)
	}
	m := providerTestManager(t, map[string]Config{"bundle": {Type: "file", Path: "rules.zip", PathInBundle: "nested/list.yaml", Behavior: "domain"}})
	if !m.Get("bundle").MatchDomain("bundle.example") {
		t.Fatal("zip bundle did not match")
	}
	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "list.yaml", Size: int64(len(payload)), Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	selected, err := extractBundleMember(tgz.Bytes(), "list.yaml", defaultSizeLimit)
	if err != nil || string(selected) != payload {
		t.Fatalf("tar.gz extraction failed: %q %v", selected, err)
	}
	if _, err := extractBundleMember(data, "nested/list.yaml", 2); err == nil {
		t.Fatal("zip expanded size limit ignored")
	}
	if _, err := extractBundleMember(tgz.Bytes(), "list.yaml", 2); err == nil {
		t.Fatal("tar expanded stream size limit ignored")
	}
	duplicate := makeProviderZip(t, [][2]string{{"list", payload}, {"list", payload}})
	if _, err := extractBundleMember(duplicate, "list", defaultSizeLimit); err == nil {
		t.Fatal("duplicate member accepted")
	}
}

func TestZIPDirectoryLimits(t *testing.T) {
	good := makeProviderZip(t, [][2]string{{"rules", "payload: [example.com]"}})
	if err := validateZIPDirectory(good); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func([]byte){
		func(b []byte) { binary.LittleEndian.PutUint16(b[len(b)-12:], 10001) },
		func(b []byte) { binary.LittleEndian.PutUint16(b[len(b)-12:], 0) },
		func(b []byte) { binary.LittleEndian.PutUint32(b[len(b)-6:], 0xffffffff) },
		func(b []byte) { binary.LittleEndian.PutUint16(b[len(b)-2:], 1) },
	} {
		bad := bytes.Clone(good)
		mutate(bad)
		if err := validateZIPDirectory(bad); err == nil {
			t.Fatal("invalid ZIP metadata was accepted")
		}
	}
	var directory bytes.Buffer
	for i := 0; i < 10001; i++ {
		var header [46]byte
		binary.LittleEndian.PutUint32(header[:], 0x02014b50)
		directory.Write(header[:])
	}
	var end [22]byte
	binary.LittleEndian.PutUint32(end[:], 0x06054b50)
	binary.LittleEndian.PutUint32(end[12:], uint32(directory.Len()))
	directory.Write(end[:])
	if err := validateZIPDirectory(directory.Bytes()); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("forged small count bypassed actual entry limit: %v", err)
	}
}

func TestProviderMRSExpandedLimit(t *testing.T) {
	providerTestDir(t)
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(1024))
	if err != nil {
		t.Fatal(err)
	}
	defer encoder.Close()
	compressed := encoder.EncodeAll(bytes.Repeat([]byte{'x'}, 4096), nil)
	if len(compressed) >= 1024 {
		t.Fatal("test fixture did not compress sufficiently")
	}
	if err := os.WriteFile("oversize.mrs", compressed, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(nil, map[string]Config{"mrs": {Type: "file", Path: "oversize.mrs", Behavior: "domain", Format: "mrs", SizeLimit: 1024}})
	if err == nil {
		m.Close()
		t.Fatal("MRS expanded size limit ignored")
	}
	if !strings.Contains(err.Error(), "exceed") {
		t.Fatalf("expected expanded size rejection, got %v", err)
	}
}

func TestProviderRejectsFIFO(t *testing.T) {
	providerTestDir(t)
	mkfifo, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("mkfifo is not available on this platform")
	}
	if err := exec.Command(mkfifo, "fifo").Run(); err != nil {
		t.Fatal(err)
	}
	if m, err := NewManager(nil, map[string]Config{"fifo": {Type: "file", Path: "fifo", Behavior: "domain"}}); err == nil {
		m.Close()
		t.Fatal("FIFO was accepted as rule file")
	}
}

func TestProviderUpdateCancellation(t *testing.T) {
	providerTestDir(t)
	m := providerTestManager(t, map[string]Config{"inline": {Type: "inline", Behavior: "domain", Payload: []string{"example.com"}}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.Get("inline").Update(ctx); err == nil {
		t.Fatal("canceled update succeeded")
	}
}
