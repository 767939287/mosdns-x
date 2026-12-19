package coremain

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/pmkol/mosdns-x/pkg/matcher/domain"
)

func geoUpdateInterval(hours int) (time.Duration, error) {
	if hours == 0 {
		hours = 24
	}
	if hours < 0 || int64(hours) > int64((1<<63-1)/time.Hour) {
		return 0, fmt.Errorf("invalid geo-update-interval %d: expected positive hours", hours)
	}
	return time.Duration(hours) * time.Hour, nil
}

type geoSiteStatus struct {
	Path          string   `json:"path"`
	AutoUpdate    bool     `json:"auto_update"`
	IntervalHours int      `json:"interval_hours"`
	Selectors     []string `json:"selectors"`
	LastSuccess   string   `json:"last_success"`
	LastError     string   `json:"last_error"`
}

func (m *Mosdns) registerGeoSiteAPI(token string, autoUpdate bool, interval time.Duration) {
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
		path, selectors, lastSuccess, lastError := m.geoSite.Status()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(geoSiteStatus{
			Path: path, AutoUpdate: autoUpdate, IntervalHours: int(interval / time.Hour),
			Selectors: selectors, LastSuccess: lastSuccess, LastError: lastError,
		})
	}
	m.httpAPIMux.HandleFunc("GET /geosite/status", protect(status))
	m.httpAPIMux.HandleFunc("POST /geosite/update", protect(func(w http.ResponseWriter, r *http.Request) {
		err := m.geoSite.Update(r.Context())
		switch {
		case errors.Is(err, domain.ErrGeoSiteUpdateInProgress):
			http.Error(w, err.Error(), http.StatusConflict)
		case err != nil:
			m.logger.Warn("geosite update failed", zap.Error(err))
			http.Error(w, err.Error(), http.StatusBadGateway)
		default:
			status(w, r)
		}
	}))
}

func (m *Mosdns) startGeoSiteUpdates(interval time.Duration) {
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
				err := m.geoSite.Update(ctx)
				if ctx.Err() == nil && err != nil && !errors.Is(err, domain.ErrGeoSiteUpdateInProgress) {
					m.logger.Warn("scheduled geosite update failed", zap.Error(err))
				}
			}
		}
	})
}
