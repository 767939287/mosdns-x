package mlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLogConfigOverwriteDecode(t *testing.T) {
	var lc LogConfig
	if err := yaml.Unmarshal([]byte("level: info\noverwrite: true\n"), &lc); err != nil {
		t.Fatal(err)
	}
	if !lc.Overwrite {
		t.Fatal("overwrite field was not decoded")
	}

	var def LogConfig
	if err := yaml.Unmarshal([]byte("level: info\n"), &def); err != nil {
		t.Fatal(err)
	}
	if def.Overwrite {
		t.Fatal("overwrite should default to false")
	}
}

func TestNewLoggerFileOverwrite(t *testing.T) {
	const oldLine = "old log line\n"

	for _, tc := range []struct {
		name        string
		overwrite   bool
		wantOldLine bool
	}{
		{name: "append", overwrite: false, wantOldLine: true},
		{name: "overwrite", overwrite: true, wantOldLine: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "mosdns.log")
			if err := os.WriteFile(p, []byte(oldLine), 0o600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}

			lg, err := NewLogger(&LogConfig{Level: "info", File: p, Overwrite: tc.overwrite})
			if err != nil {
				t.Fatal(err)
			}
			lg.Info("new message")
			if err := lg.Sync(); err != nil {
				t.Fatal(err)
			}

			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			got := string(data)
			if strings.Contains(got, oldLine) != tc.wantOldLine {
				t.Fatalf("old line presence = %v, want %v; file content:\n%s", strings.Contains(got, oldLine), tc.wantOldLine, got)
			}
			if !strings.Contains(got, "new message") {
				t.Fatalf("new log entry missing; file content:\n%s", got)
			}

			after, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if after.Mode() != before.Mode() {
				t.Fatalf("file mode changed: %v -> %v", before.Mode(), after.Mode())
			}
		})
	}
}

func TestNewLoggerOverwriteRejectsNonRegularFile(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err != nil {
		t.Skip("/dev/null not available")
	}
	if _, err := NewLogger(&LogConfig{Level: "info", File: "/dev/null", Overwrite: true}); err == nil {
		t.Fatal("expected overwrite on non-regular file to fail")
	}
}

func TestNewLoggerOverwriteFileURL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mosdns.log")
	if err := os.WriteFile(p, []byte("old log line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lg, err := NewLogger(&LogConfig{Level: "info", File: "file://" + p, Overwrite: true})
	if err != nil {
		t.Fatal(err)
	}
	lg.Info("new message")
	if err := lg.Sync(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if strings.Contains(got, "old log line") {
		t.Fatalf("old line should be truncated; file content:\n%s", got)
	}
	if !strings.Contains(got, "new message") {
		t.Fatalf("new log entry missing; file content:\n%s", got)
	}
}

func TestNewLoggerOverwriteSymlinkToRegularFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.log")
	if err := os.WriteFile(target, []byte("old log line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "current.log")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	lg, err := NewLogger(&LogConfig{Level: "info", File: link, Overwrite: true})
	if err != nil {
		t.Fatal(err)
	}
	lg.Info("new message")
	if err := lg.Sync(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if strings.Contains(got, "old log line") || !strings.Contains(got, "new message") {
		t.Fatalf("symlink target not overwritten correctly; file content:\n%s", got)
	}
}
