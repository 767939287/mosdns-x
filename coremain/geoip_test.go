package coremain

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/pmkol/mosdns-x/pkg/matcher/netlist"
	"github.com/pmkol/mosdns-x/pkg/matcher/v2data"
	"github.com/pmkol/mosdns-x/pkg/safe_close"
)

func testGeoIPData(t *testing.T) []byte {
	t.Helper()
	b, err := proto.Marshal(&v2data.GeoIPList{Entry: []*v2data.GeoIP{{
		CountryCode: "CN",
		Cidr:        []*v2data.CIDR{{Ip: []byte{1, 2, 3, 0}, Prefix: 24}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoadGeoIPConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte(`geoip-path: geoip.dat
geo-auto-update: true
geo-update-interval: 12
geox-url:
  geoip: https://example.invalid/geoip.dat
api:
  http: 127.0.0.1:8080
  geoip_update_token: DemoToken
`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GeoIPPath != "geoip.dat" || !cfg.GeoAutoUpdate || cfg.GeoInterval != 12 ||
		cfg.GeoxURL.GeoIP != "https://example.invalid/geoip.dat" || cfg.API.GeoIPUpdateToken != "DemoToken" {
		t.Fatal("GeoIP configuration was not decoded")
	}
}

func TestGeoIPUpdateAPI(t *testing.T) {
	data := testGeoIPData(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(data)
	}))
	defer upstream.Close()
	path := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	geoIP, err := netlist.NewGeoIP(path, upstream.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer geoIP.Close()
	t.Setenv("MOSDNS_GEOIP_TOKEN", "TestToken")
	t.Setenv("MOSDNS_GEOSITE_TOKEN", "")
	m := &Mosdns{geoIP: geoIP, httpAPIMux: http.NewServeMux(), logger: zap.NewNop(), sc: safe_close.NewSafeClose()}
	m.registerGeoIPAPI("", true, 24*time.Hour)
	for _, tc := range []struct {
		method, endpoint, token string
		code                    int
	}{
		{"GET", "/geoip/status", "", 401},
		{"POST", "/geoip/update", "Bearer testtoken", 401},
		{"GET", "/geoip/update", "Bearer TestToken", 405},
		{"GET", "/geoip/status", "Bearer TestToken", 200},
		{"POST", "/geoip/update", "Bearer TestToken", 200},
	} {
		req := httptest.NewRequest(tc.method, tc.endpoint, nil)
		req.Header.Set("Authorization", tc.token)
		r := httptest.NewRecorder()
		m.httpAPIMux.ServeHTTP(r, req)
		if r.Code != tc.code {
			t.Errorf("%s %s with token %q: got %d, want %d", tc.method, tc.endpoint, tc.token, r.Code, tc.code)
		}
		if r.Code == 200 && tc.method == "POST" {
			var status geoIPStatus
			if err := json.Unmarshal(r.Body.Bytes(), &status); err != nil {
				t.Fatal(err)
			}
			if status.LastSuccess == "" || status.LastError != "" || len(status.Categories) != 1 || status.Categories[0] != "cn" {
				t.Errorf("unexpected update response: %+v", status)
			}
		}
	}
}

func TestGeoIPPeriodicUpdate(t *testing.T) {
	hit := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hit <- struct{}{}:
		default:
		}
		http.Error(w, "test response", http.StatusBadGateway)
	}))
	defer upstream.Close()
	path := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(path, testGeoIPData(t), 0600); err != nil {
		t.Fatal(err)
	}
	geoIP, err := netlist.NewGeoIP(path, upstream.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	defer geoIP.Close()
	m := &Mosdns{geoIP: geoIP, logger: zap.NewNop(), sc: safe_close.NewSafeClose()}
	m.startGeoIPUpdates(time.Millisecond)
	defer func() {
		m.sc.Done()
		m.sc.CloseWait()
	}()
	select {
	case <-hit:
	case <-time.After(5 * time.Second):
		t.Fatal("periodic update did not contact upstream")
	}
}

func TestGeoIPUpdateTokenFallback(t *testing.T) {
	if got := geoIPUpdateToken(APIConfig{}); got != "" {
		t.Fatalf("expected empty token, got %q", got)
	}
	if got := geoIPUpdateToken(APIConfig{GeoSiteUpdateToken: "site"}); got != "site" {
		t.Fatalf("expected GeoSite token fallback, got %q", got)
	}
	if got := geoIPUpdateToken(APIConfig{GeoIPUpdateToken: "ip", GeoSiteUpdateToken: "site"}); got != "ip" {
		t.Fatalf("expected GeoIP token to win, got %q", got)
	}
}
