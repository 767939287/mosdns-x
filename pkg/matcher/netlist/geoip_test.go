package netlist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/pmkol/mosdns-x/pkg/matcher/v2data"
)

func encodeGeoIP(t *testing.T, entries ...*v2data.GeoIP) []byte {
	t.Helper()
	b, err := proto.Marshal(&v2data.GeoIPList{Entry: entries})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func geoIPEntry(code string, prefix byte, bits uint32) *v2data.GeoIP {
	return &v2data.GeoIP{CountryCode: code, Cidr: []*v2data.CIDR{{
		Ip: []byte{prefix, prefix, prefix, 0}, Prefix: bits,
	}}}
}

func TestGeoIPBootstrapAndUpdate(t *testing.T) {
	v1 := encodeGeoIP(t, geoIPEntry("CN", 1, 24))
	v2 := encodeGeoIP(t, geoIPEntry("CN", 1, 24), geoIPEntry("US", 2, 24))
	var payload atomic.Value
	payload.Store(v1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload.Load().([]byte))
	}))
	defer upstream.Close()

	path := filepath.Join(t.TempDir(), "geoip.dat")
	g, err := NewGeoIP(path, upstream.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(v1) {
		t.Fatalf("bootstrap did not persist file: err=%v", err)
	}
	p, categories, lastSuccess, lastError := g.Status()
	if p != path || !reflect.DeepEqual(categories, []string{"cn"}) || lastSuccess == "" || lastError != "" {
		t.Fatalf("unexpected status: %q %v %q %q", p, categories, lastSuccess, lastError)
	}

	payload.Store(v2)
	if err := g.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(path)
	if err != nil || string(got) != string(v2) {
		t.Fatalf("update did not persist file: err=%v", err)
	}
	_, categories, _, lastError = g.Status()
	if !reflect.DeepEqual(categories, []string{"cn", "us"}) || lastError != "" {
		t.Fatalf("unexpected status after update: %v %q", categories, lastError)
	}
}

func TestGeoIPUpdateKeepsLastGoodSnapshot(t *testing.T) {
	good := encodeGeoIP(t, geoIPEntry("CN", 1, 24))
	var payload atomic.Value
	payload.Store(good)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload.Load().([]byte))
	}))
	defer upstream.Close()

	path := filepath.Join(t.TempDir(), "geoip.dat")
	g, err := NewGeoIP(path, upstream.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	payload.Store([]byte("not a geoip list"))
	if err := g.Update(context.Background()); err == nil {
		t.Fatal("invalid update was accepted")
	}
	_, categories, _, lastError := g.Status()
	if !reflect.DeepEqual(categories, []string{"cn"}) || lastError == "" {
		t.Fatalf("last good snapshot was not kept: %v %q", categories, lastError)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(good) {
		t.Fatalf("file was changed by failed update: err=%v", err)
	}

	for _, bad := range [][]*v2data.GeoIP{
		nil,
		{geoIPEntry("", 1, 24)},
		{geoIPEntry("CN", 1, 24), geoIPEntry("cn", 2, 24)},
	} {
		payload.Store(encodeGeoIP(t, bad...))
		if err := g.Update(context.Background()); err == nil {
			t.Fatalf("invalid geoip data was accepted: %v", bad)
		}
	}
}

func TestGeoIPDownloadRejectsRedirectToLoopback(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/geoip.dat", http.StatusFound)
	}))
	defer upstream.Close()
	path := filepath.Join(t.TempDir(), "geoip.dat")
	if _, err := NewGeoIP(path, upstream.URL, true); err == nil {
		t.Fatal("redirect to loopback was accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file was persisted after rejected redirect: %v", err)
	}
}

func TestGeoIPRedirectAuthority(t *testing.T) {
	for _, tc := range []struct {
		source, dest string
		allowed      bool
	}{
		{"https://github.com/a/geoip.dat", "https://GitHub.com:443/b/geoip.dat", true},
		{"https://GitHub.com:443/a", "https://release-assets.githubusercontent.com/b", true},
		{"https://github.com:8443/a", "https://release-assets.githubusercontent.com/b", false},
		{"https://github.com/a", "https://example.com/b", false},
	} {
		src, err := url.Parse(tc.source)
		if err != nil {
			t.Fatal(err)
		}
		dst, err := url.Parse(tc.dest)
		if err != nil {
			t.Fatal(err)
		}
		if got := geoIPRedirectAllowed(src, dst); got != tc.allowed {
			t.Errorf("redirect %s -> %s: got %v, want %v", tc.source, tc.dest, got, tc.allowed)
		}
	}
}

func TestParseV2rayIPDatExtractsSelectedTags(t *testing.T) {
	data := encodeGeoIP(t, geoIPEntry("CN", 1, 24), geoIPEntry("US", 2, 24))
	l, err := ParseV2rayIPDat(data, "cn")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := l.Match(netip.MustParseAddr("1.1.1.1")); !ok {
		t.Fatal("cn prefix was not loaded")
	}
	if ok, _ := l.Match(netip.MustParseAddr("2.2.2.2")); ok {
		t.Fatal("unselected us prefix was loaded")
	}
	l, err = ParseV2rayIPDat(data, "cn,us")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := l.Match(netip.MustParseAddr("2.2.2.2")); !ok {
		t.Fatal("us prefix was not loaded")
	}
	if _, err := ParseV2rayIPDat(data, "missing"); err == nil {
		t.Fatal("missing tag was accepted")
	}
	if _, err := ParseV2rayIPDat([]byte{0xff}, "cn"); err == nil {
		t.Fatal("malformed data was accepted")
	}
}
