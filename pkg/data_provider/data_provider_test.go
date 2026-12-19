package data_provider

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

type recordingListener struct {
	mu      sync.Mutex
	payload []byte
	updated chan struct{}
}

func (l *recordingListener) Update(data []byte) error {
	l.mu.Lock()
	l.payload = append([]byte(nil), data...)
	l.mu.Unlock()
	select {
	case l.updated <- struct{}{}:
	default:
	}
	return nil
}

func TestAutoReloadAfterAtomicReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(path, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	dp, err := NewDataProvider(zap.NewNop(), DataProviderConfig{Tag: "test", File: path, AutoReload: true})
	if err != nil {
		t.Fatal(err)
	}
	defer dp.Close()
	listener := &recordingListener{updated: make(chan struct{}, 4)}
	if err := dp.LoadAndAddListener(listener); err != nil {
		t.Fatal(err)
	}
	<-listener.updated

	for i, want := range []string{"second", "third"} {
		tmp, err := os.CreateTemp(dir, ".replace-*")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tmp.WriteString(want); err != nil {
			t.Fatal(err)
		}
		if err := tmp.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp.Name(), path); err != nil {
			t.Fatal(err)
		}
		select {
		case <-listener.updated:
		case <-time.After(5 * time.Second):
			t.Fatalf("replacement #%d was not reloaded", i+1)
		}
		listener.mu.Lock()
		got := string(listener.payload)
		listener.mu.Unlock()
		if got != want {
			t.Fatalf("replacement #%d: got %q, want %q", i+1, got, want)
		}
	}
}

func TestAutoReloadAfterRemoveAndRecreate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(path, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	dp, err := NewDataProvider(zap.NewNop(), DataProviderConfig{Tag: "test", File: path, AutoReload: true})
	if err != nil {
		t.Fatal(err)
	}
	defer dp.Close()
	listener := &recordingListener{updated: make(chan struct{}, 4)}
	if err := dp.LoadAndAddListener(listener); err != nil {
		t.Fatal(err)
	}
	<-listener.updated

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(path, []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-listener.updated:
	case <-time.After(5 * time.Second):
		t.Fatal("recreated file was not reloaded")
	}
	listener.mu.Lock()
	got := string(listener.payload)
	listener.mu.Unlock()
	if got != "second" {
		t.Fatalf("got %q, want %q", got, "second")
	}
}
