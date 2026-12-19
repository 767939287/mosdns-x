package coremain

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/matcher/netlist"
)

type geoIPStatus struct {
	Path          string   `json:"path"`
	AutoUpdate    bool     `json:"auto_update"`
	IntervalHours int      `json:"interval_hours"`
	Categories    []string `json:"categories"`
	LastSuccess   string   `json:"last_success"`
	LastError     string   `json:"last_error"`
}

func geoIPUpdateToken(cfg APIConfig) string {
	if cfg.GeoIPUpdateToken != "" {
		return cfg.GeoIPUpdateToken
	}
	return cfg.GeoSiteUpdateToken
}

func (m *Mosdns) registerGeoIPAPI(token string, autoUpdate bool, interval time.Duration) {
	if m.geoIP == nil {
		return
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv("MOSDNS_GEOIP_TOKEN"))
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv("MOSDNS_GEOSITE_TOKEN"))
	}
	if token == "" {
		return
	}
	want := []byte("Bearer " + token)
	protect := func(handler http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			handler(w, r)
		}
	}
	status := func(w http.ResponseWriter, _ *http.Request) {
		path, categories, lastSuccess, lastError := m.geoIP.Status()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(geoIPStatus{
			Path: path, AutoUpdate: autoUpdate, IntervalHours: int(interval / time.Hour),
			Categories: categories, LastSuccess: lastSuccess, LastError: lastError,
		})
	}
	m.httpAPIMux.HandleFunc("GET /geoip/status", protect(status))
	m.httpAPIMux.HandleFunc("POST /geoip/update", protect(func(w http.ResponseWriter, r *http.Request) {
		err := m.geoIP.Update(r.Context())
		switch {
		case errors.Is(err, netlist.ErrGeoIPUpdateInProgress):
			http.Error(w, err.Error(), http.StatusConflict)
		case err != nil:
			m.logger.Warn("geoip update failed", zap.Error(err))
			http.Error(w, err.Error(), http.StatusBadGateway)
		default:
			status(w, r)
		}
	}))
}

func (m *Mosdns) startGeoIPUpdates(interval time.Duration) {
	m.sc.Attach(func(done func(), closeSignal <-chan struct{}) {
		defer done()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-closeSignal:
				cancel()
			case <-ctx.Done():
			}
		}()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				err := m.geoIP.Update(ctx)
				if ctx.Err() == nil && err != nil && !errors.Is(err, netlist.ErrGeoIPUpdateInProgress) {
					m.logger.Warn("scheduled geoip update failed", zap.Error(err))
				}
			}
		}
	})
}
