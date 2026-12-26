package netlist

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestGeoIPMatcherTracksUpdates(t *testing.T) {
	v1 := encodeGeoIP(t, geoIPEntry("CN", 1, 24))
	v2 := encodeGeoIP(t, geoIPEntry("CN", 3, 24))
	v4 := encodeGeoIP(t, geoIPEntry("CN", 4, 24))
	var payload atomic.Value
	payload.Store(v1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload.Load().([]byte))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(path, v1, 0600); err != nil {
		t.Fatal(err)
	}
	g, err := NewGeoIP(path, upstream.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	matcher, err := g.NewMatcher([]string{"CN"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := matcher.Match(netip.MustParseAddr("1.1.1.1")); err != nil || !ok {
		t.Fatalf("initial cn match: ok=%v err=%v", ok, err)
	}
	if ok, err := matcher.Match(netip.MustParseAddr("3.3.3.3")); err != nil || ok {
		t.Fatalf("unexpected initial match: ok=%v err=%v", ok, err)
	}

	payload.Store(v2)
	if err := g.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ok, err := matcher.Match(netip.MustParseAddr("3.3.3.3")); err != nil || !ok {
		t.Fatalf("updated cn match: ok=%v err=%v", ok, err)
	}

	payload.Store(encodeGeoIP(t, geoIPEntry("US", 2, 24)))
	if err := g.Update(context.Background()); err == nil {
		t.Fatal("update missing a loaded category was accepted")
	}
	if ok, err := matcher.Match(netip.MustParseAddr("3.3.3.3")); err != nil || !ok {
		t.Fatalf("matcher changed after failed update: ok=%v err=%v", ok, err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved, v2) {
		t.Fatal("geoip file changed after failed category update")
	}

	if _, err := g.NewMatcher([]string{"cn,us"}); err == nil {
		t.Fatal("missing geoip category was accepted")
	}
	if _, err := g.NewMatcher([]string{" "}); err == nil {
		t.Fatal("empty geoip category was accepted")
	}

	payload.Store(v4)
	originalPath := g.path
	g.path = filepath.Join(dir, "missing", "geoip.dat")
	if err := g.Update(context.Background()); err == nil {
		t.Fatal("geoip persist failure was accepted")
	}
	g.path = originalPath
	if ok, err := matcher.Match(netip.MustParseAddr("3.3.3.3")); err != nil || !ok {
		t.Fatalf("matcher changed after persist failure: ok=%v err=%v", ok, err)
	}
	if ok, err := matcher.Match(netip.MustParseAddr("4.4.4.4")); err != nil || ok {
		t.Fatalf("matcher picked up unpersisted data: ok=%v err=%v", ok, err)
	}

	if err := matcher.Close(); err != nil {
		t.Fatal(err)
	}
	if len(g.matchers) != 0 {
		t.Fatalf("matcher was not detached: %d remain", len(g.matchers))
	}
}
