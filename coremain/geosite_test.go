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

	"github.com/pmkol/mosdns-x/pkg/matcher/domain"
	"github.com/pmkol/mosdns-x/pkg/matcher/v2data"
	"github.com/pmkol/mosdns-x/pkg/safe_close"
)

func TestLoadGeoSiteConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := []byte(`geosite-path: geosite.dat
geo-auto-update: true
geo-update-interval: 12
geox-url:
  geosite: https://example.invalid/geosite.dat
api:
  http: 127.0.0.1:8080
  geosite_update_token: DemoToken
`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GeoSitePath != "geosite.dat" || !cfg.GeoAutoUpdate || cfg.GeoInterval != 12 ||
		cfg.GeoxURL.GeoSite != "https://example.invalid/geosite.dat" || cfg.API.GeoSiteUpdateToken != "DemoToken" {
		t.Fatal("GeoSite configuration was not decoded")
	}
}

func TestGeoSiteUpdateAPI(t *testing.T) {
	data, err := proto.Marshal(&v2data.GeoSiteList{Entry: []*v2data.GeoSite{
		{CountryCode: "CN", Domain: []*v2data.Domain{{Type: v2data.Domain_Full, Value: "test.example"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(data)
	}))
	defer upstream.Close()
	path := filepath.Join(t.TempDir(), "geosite.dat")
	geoSite, err := domain.NewGeoSite(path, upstream.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := geoSite.Seal(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MOSDNS_GEOSITE_TOKEN", "TestToken")
	m := &Mosdns{geoSite: geoSite, httpAPIMux: http.NewServeMux(), logger: zap.NewNop(), sc: safe_close.NewSafeClose()}
	m.registerGeoSiteAPI("", true, 24*time.Hour)
	for _, tc := range []struct {
		method, endpoint, token string
		code                    int
	}{
		{"GET", "/geosite/status", "", 401},
		{"POST", "/geosite/update", "Bearer testtoken", 401},
		{"GET", "/geosite/update", "Bearer TestToken", 405},
		{"GET", "/geosite/status", "Bearer TestToken", 200},
		{"POST", "/geosite/update", "Bearer TestToken", 200},
	} {
		req := httptest.NewRequest(tc.method, tc.endpoint, nil)
		req.Header.Set("Authorization", tc.token)
		r := httptest.NewRecorder()
		m.httpAPIMux.ServeHTTP(r, req)
		if r.Code != tc.code {
			t.Fatalf("%s %s returned %d, want %d", tc.method, tc.endpoint, r.Code, tc.code)
		}
		if tc.code == 200 {
			var status geoSiteStatus
			if err := json.Unmarshal(r.Body.Bytes(), &status); err != nil {
				t.Fatal(err)
			}
			if status.Path != path || !status.AutoUpdate || status.IntervalHours != 24 || status.Selectors == nil || status.LastError != "" {
				t.Fatalf("unexpected status: %+v", status)
			}
			if tc.method == "POST" {
				if _, err := time.Parse(time.RFC3339, status.LastSuccess); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func TestGeoSitePeriodicUpdate(t *testing.T) {
	hit := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hit <- struct{}{}:
		default:
		}
		http.Error(w, "test response", http.StatusBadGateway)
	}))
	defer upstream.Close()
	geoSite, err := domain.NewGeoSite(filepath.Join(t.TempDir(), "geosite.dat"), upstream.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := geoSite.Seal(); err != nil {
		t.Fatal(err)
	}
	m := &Mosdns{geoSite: geoSite, logger: zap.NewNop(), sc: safe_close.NewSafeClose()}
	m.startGeoSiteUpdates(time.Millisecond)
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
