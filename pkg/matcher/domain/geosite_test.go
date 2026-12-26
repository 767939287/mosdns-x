package domain

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/pmkol/mosdns-x/pkg/data_provider"
	"github.com/pmkol/mosdns-x/pkg/matcher/v2data"
)

func encodeGeoSite(t *testing.T, entries ...*v2data.GeoSite) []byte {
	t.Helper()
	b, err := proto.Marshal(&v2data.GeoSiteList{Entry: entries})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func category(tag, name string) *v2data.GeoSite {
	return &v2data.GeoSite{CountryCode: tag, Domain: []*v2data.Domain{{Type: v2data.Domain_Full, Value: name}}}
}

func matchesGeoSite(t *testing.T, m Matcher[struct{}], name string, want bool) {
	t.Helper()
	if _, got := m.Match(name); got != want {
		t.Fatalf("Match(%q) = %t, want %t", name, got, want)
	}
}

func TestGeoSiteSelector(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geosite.dat")
	a := &v2data.Domain_Attribute{Key: "A"}
	b := &v2data.Domain_Attribute{Key: "b"}
	data := encodeGeoSite(t, &v2data.GeoSite{CountryCode: "Example", Domain: []*v2data.Domain{
		{Type: v2data.Domain_Domain, Value: "suffix.test", Attribute: []*v2data.Domain_Attribute{a, b}},
		{Type: v2data.Domain_Full, Value: "full.test", Attribute: []*v2data.Domain_Attribute{a, b}},
		{Type: v2data.Domain_Plain, Value: "keyword", Attribute: []*v2data.Domain_Attribute{a, b}},
		{Type: v2data.Domain_Regex, Value: `^host[0-9]+\.test$`, Attribute: []*v2data.Domain_Attribute{a, b}},
		{Type: v2data.Domain_Full, Value: "only-a.test", Attribute: []*v2data.Domain_Attribute{a}},
	}})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	g, err := NewGeoSite(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := BatchLoadDomainProvider([]string{"geosite:EXAMPLE@a@B", "full:static.test"}, nil, g)
	if err != nil {
		t.Fatal(err)
	}
	inverse, err := BatchLoadDomainProvider([]string{"geosite:!example@a@b"}, nil, g)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"missing", "example@", "example@absent"} {
		if _, err := g.register(t.Context(), invalid); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
	if err := g.Seal(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"WWW.SUFFIX.TEST.", "full.test", "my-keyword.test", "host21.test", "static.test"} {
		matchesGeoSite(t, m, name, true)
	}
	for _, name := range []string{"sub.full.test", "only-a.test", "notsuffix.test", "hostx.test"} {
		matchesGeoSite(t, m, name, false)
	}
	matchesGeoSite(t, inverse, "full.test", false)
	matchesGeoSite(t, inverse, "only-a.test", true)
	_, selectors, _, _ := g.Status()
	if !reflect.DeepEqual(selectors, []string{"example@a@b"}) {
		t.Fatalf("selectors = %v", selectors)
	}
}

func TestGeoSiteUpdateKeepsLastGoodSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geosite.dat")
	before := encodeGeoSite(t, category("CN", "before.test"), category("ADS", "old-ad.test"))
	after := encodeGeoSite(t, category("CN", "after.test"), category("ADS", "new-ad.test"))
	incomplete := encodeGeoSite(t, category("CN", "partial.test"))
	var response atomic.Value
	response.Store(before)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(response.Load().([]byte))
	}))
	defer upstream.Close()

	g, err := NewGeoSite(path, upstream.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	cn, err := g.register(t.Context(), "cn")
	if err != nil {
		t.Fatal(err)
	}
	ads, err := g.register(t.Context(), "ads")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("bootstrap saved data before validating all selectors: %v", err)
	}
	if err := g.Seal(); err != nil {
		t.Fatal(err)
	}
	for _, body := range [][]byte{incomplete, {0xff}} {
		response.Store(body)
		if err := g.Update(t.Context()); err == nil {
			t.Fatal("invalid refresh reported success")
		}
		matchesGeoSite(t, geoSiteMatcherGroup{source: g, matchers: []geoSiteMatcher{cn}}, "before.test", true)
		matchesGeoSite(t, geoSiteMatcherGroup{source: g, matchers: []geoSiteMatcher{cn}}, "partial.test", false)
		matchesGeoSite(t, geoSiteMatcherGroup{source: g, matchers: []geoSiteMatcher{ads}}, "old-ad.test", true)
		saved, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(saved, before) {
			t.Fatalf("failed refresh changed data on disk: %v", err)
		}
		_, _, success, failure := g.Status()
		if success == "" || failure == "" {
			t.Fatalf("expected both historical success and failure, got %q, %q", success, failure)
		}
	}

	response.Store(after)
	if err := g.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	matchesGeoSite(t, geoSiteMatcherGroup{source: g, matchers: []geoSiteMatcher{cn}}, "before.test", false)
	matchesGeoSite(t, geoSiteMatcherGroup{source: g, matchers: []geoSiteMatcher{cn}}, "after.test", true)
	matchesGeoSite(t, geoSiteMatcherGroup{source: g, matchers: []geoSiteMatcher{ads}}, "new-ad.test", true)
	saved, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(saved, after) {
		t.Fatalf("successful refresh did not replace data: %v", err)
	}
	_, _, success, failure := g.Status()
	if success == "" || failure != "" {
		t.Fatalf("expected success and no failure, got %q, %q", success, failure)
	}
}

func TestGeoSiteCancelledUpdateAndConcurrentUpdate(t *testing.T) {
	started := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer upstream.Close()
	g, err := NewGeoSite(filepath.Join(t.TempDir(), "geosite.dat"), upstream.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Seal(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- g.Update(ctx) }()
	<-started
	if err := g.Update(t.Context()); err != ErrGeoSiteUpdateInProgress {
		t.Fatalf("concurrent update = %v", err)
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancelled update reported success")
	}
}

func TestParseTextDomainFileWithGeoSite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geosite.dat")
	data := encodeGeoSite(t, &v2data.GeoSite{CountryCode: "CN", Domain: []*v2data.Domain{
		{Type: v2data.Domain_Domain, Value: "cn-only.test"},
		{Type: v2data.Domain_Full, Value: "full-cn.test"},
	}}, &v2data.GeoSite{CountryCode: "ADS", Domain: []*v2data.Domain{
		{Type: v2data.Domain_Domain, Value: "ad-only.test", Attribute: []*v2data.Domain_Attribute{{Key: "ads"}}},
	}})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	g, err := NewGeoSite(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := parseTextDomainFile([]byte(`
# plain and typed rules
plain.test
full:exact.test
keyword:tracker
regexp:^re[0-9]+\.test$
geosite:CN
geosite:ADS@ads # attribute filter
`), g)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Seal(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"plain.test", "sub.plain.test", "exact.test", "mytracker.test", "re12.test", "cn-only.test", "sub.cn-only.test", "full-cn.test", "ad-only.test", "sub.ad-only.test"} {
		matchesGeoSite(t, m, name, true)
	}
	for _, name := range []string{"sub.exact.test", "re.test", "other.test"} {
		matchesGeoSite(t, m, name, false)
	}
}

func TestTextGeoSiteRegistrationAfterSealAndUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geosite.dat")
	before := encodeGeoSite(t, category("CN", "before.test"), category("ADS", "old-ad.test"))
	after := encodeGeoSite(t, category("CN", "after.test"), category("ADS", "new-ad.test"))
	var response atomic.Value
	response.Store(before)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(response.Load().([]byte))
	}))
	defer upstream.Close()

	g, err := NewGeoSite(path, upstream.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	cnRules, err := parseTextDomainFile([]byte("geosite:cn\n"), g)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Seal(); err != nil {
		t.Fatal(err)
	}
	containsADSRules, err := parseTextDomainFile([]byte("geosite:ads\n"), g)
	if err != nil {
		t.Fatal(err)
	}
	matchesGeoSite(t, cnRules, "before.test", true)
	matchesGeoSite(t, containsADSRules, "old-ad.test", true)

	response.Store(after)
	if err := g.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	matchesGeoSite(t, cnRules, "before.test", false)
	matchesGeoSite(t, cnRules, "after.test", true)
	matchesGeoSite(t, containsADSRules, "old-ad.test", false)
	matchesGeoSite(t, containsADSRules, "new-ad.test", true)
}

func TestProviderTextGeoSite(t *testing.T) {
	dir := t.TempDir()
	geoPath := filepath.Join(dir, "geosite.dat")
	if err := os.WriteFile(geoPath, encodeGeoSite(t, category("CN", "cn.test")), 0600); err != nil {
		t.Fatal(err)
	}
	rulesPath := filepath.Join(dir, "rules.txt")
	if err := os.WriteFile(rulesPath, []byte("plain.test\ngeosite:cn\n"), 0600); err != nil {
		t.Fatal(err)
	}
	g, err := NewGeoSite(geoPath, "", false)
	if err != nil {
		t.Fatal(err)
	}
	dm := data_provider.NewDataManager()
	dp, err := data_provider.NewDataProvider(zap.NewNop(), data_provider.DataProviderConfig{Tag: "rules", File: rulesPath})
	if err != nil {
		t.Fatal(err)
	}
	defer dp.Close()
	dm.AddDataProvider("rules", dp)
	m, err := BatchLoadDomainProvider([]string{"provider:rules"}, dm, g)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err := g.Seal(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"plain.test", "sub.plain.test", "cn.test"} {
		matchesGeoSite(t, m, name, true)
	}
	matchesGeoSite(t, m, "other.test", false)
}

func TestGeoSiteDownloadRejectsRedirectToLoopback(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "unexpected")
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirect.Close()
	g, err := NewGeoSite(filepath.Join(t.TempDir(), "geosite.dat"), redirect.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Seal(); err != nil {
		t.Fatal(err)
	}
	if err := g.Update(t.Context()); err == nil || hits.Load() != 0 {
		t.Fatalf("redirect result: %v, hits = %d", err, hits.Load())
	}
}

func TestParseV2rayDomainFileExtractsSelectedTags(t *testing.T) {
	data := encodeGeoSite(t, category("CN", "cn.test"), category("ADS", "ad.test"))
	m, err := ParseV2rayDomainFile(data, ParseV2Suffix("cn")...)
	if err != nil {
		t.Fatal(err)
	}
	matchesGeoSite(t, m, "cn.test", true)
	matchesGeoSite(t, m, "ad.test", false)

	m, err = ParseV2rayDomainFile(data, ParseV2Suffix("ads")...)
	if err != nil {
		t.Fatal(err)
	}
	matchesGeoSite(t, m, "ad.test", true)

	if _, err := ParseV2rayDomainFile(data, ParseV2Suffix("missing")...); err == nil {
		t.Fatal("missing tag was accepted")
	}
	if _, err := ParseV2rayDomainFile([]byte{0xff}, ParseV2Suffix("cn")...); err == nil {
		t.Fatal("malformed data was accepted")
	}
}

func TestGeoSiteLateRegistrationAfterReplacedFileUsesNewGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geosite.dat")
	first := encodeGeoSite(t, category("CN", "cn-first.test"))
	second := encodeGeoSite(t, category("CN", "cn-second-longer.test"), category("ADS", "ads-second.test"))
	if err := os.WriteFile(path, first, 0600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	g, err := NewGeoSite(path, "", false)
	if err != nil {
		t.Fatal(err)
	}
	cn, err := parseTextDomainFile([]byte("geosite:cn\n"), g)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Seal(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, second, 0600); err != nil {
		t.Fatal(err)
	}

	ads, err := parseTextDomainFile([]byte("geosite:ads\n"), g)
	if err != nil {
		t.Fatalf("late registration after file replacement: %v", err)
	}
	matchesGeoSite(t, ads, "ads-second.test", true)
	matchesGeoSite(t, ads, "ads-first.test", false)
	matchesGeoSite(t, cn, "cn-first.test", true)
	matchesGeoSite(t, cn, "cn-second-longer.test", false)
}

func TestGeoSiteUpdateKeepsFileOnTruncatedDAT(t *testing.T) {
	good := encodeGeoSite(t, category("CN", "cn.test"))
	var payload atomic.Value
	payload.Store(good)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload.Load().([]byte))
	}))
	defer upstream.Close()

	path := filepath.Join(t.TempDir(), "geosite.dat")
	if err := os.WriteFile(path, good, 0600); err != nil {
		t.Fatal(err)
	}
	g, err := NewGeoSite(path, upstream.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	cn, err := parseTextDomainFile([]byte("geosite:cn\n"), g)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Seal(); err != nil {
		t.Fatal(err)
	}

	payload.Store(good[:len(good)-2])
	if err := g.Update(t.Context()); err == nil {
		t.Fatal("truncated geosite update was accepted")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, good) {
		t.Fatalf("failed update changed file: err=%v", err)
	}
	matchesGeoSite(t, cn, "cn.test", true)
	_, _, lastSuccess, lastError := g.Status()
	if lastSuccess != "" || lastError == "" {
		t.Fatalf("unexpected status: lastSuccess=%q lastError=%q", lastSuccess, lastError)
	}
}

func TestGeoSiteLateRegistrationBootstrapsAfterSeal(t *testing.T) {
	data := encodeGeoSite(t, category("CN", "cn.test"), category("ADS", "ad.test"))
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(data)
	}))
	defer upstream.Close()

	path := filepath.Join(t.TempDir(), "geosite.dat")
	g, err := NewGeoSite(path, upstream.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Seal(); err != nil {
		t.Fatal(err)
	}
	cn, err := parseTextDomainFile([]byte("geosite:cn\n"), g)
	if err != nil {
		t.Fatal(err)
	}
	ads, err := parseTextDomainFile([]byte("geosite:ads\n"), g)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("downloads = %d, want 1", hits.Load())
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("bootstrap file missing or changed: err=%v", err)
	}
	matchesGeoSite(t, cn, "cn.test", true)
	matchesGeoSite(t, ads, "ad.test", true)
	_, _, lastSuccess, lastError := g.Status()
	if lastSuccess == "" || lastError != "" {
		t.Fatalf("unexpected status: lastSuccess=%q lastError=%q", lastSuccess, lastError)
	}
}
