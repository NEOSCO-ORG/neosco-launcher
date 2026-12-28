package state

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateConfigState(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg, err := s.UpdateConfig()
	if err != nil || cfg.URL != "" || cfg.IntervalHours != 24 {
		t.Fatal("default update config", cfg, err)
	}
	for _, tc := range []struct {
		url  string
		hour int
	}{
		{"https://example.test/latest.json", -1},
		{"https://example.test/latest.json", 721},
		{"bad\nurl", 12},
	} {
		if err = s.SetUpdateSettings("owner", tc.url, tc.hour); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid update config accepted", tc, err)
		}
	}
	if err = s.SetUpdateSettings("owner", "https://example.test/latest.json", 12); err != nil {
		t.Fatal(err)
	}
	cfg, err = s.UpdateConfig()
	if err != nil || cfg.URL != "https://example.test/latest.json" || cfg.IntervalHours != 12 {
		t.Fatal("saved update config", cfg, err)
	}
	// ReadUpdateURL must work without acquiring engine.lock while Store is open.
	if got := ReadUpdateURL(filepath.Join(filepath.Dir(t.TempDir()), "nonexistent")); got != "" {
		t.Fatalf("expected empty URL for missing dir, got %q", got)
	}
	events, err := s.Audit()
	if err != nil || len(events) == 0 || events[0].Action != "update.configure" || !strings.Contains(events[0].Target, "12h") {
		t.Fatal("update config audit", events, err)
	}
}

func TestReadUpdateURLWithoutLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if got := ReadUpdateURL(dir); got != "" {
		t.Fatalf("expected empty URL before init, got %q", got)
	}
	s, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetUpdateSettings("owner", "https://updates.example.test/update.json", 6); err != nil {
		s.Close()
		t.Fatal(err)
	}
	// While Store is open and holding engine.lock:
	if got := ReadUpdateURL(dir); got != "https://updates.example.test/update.json" {
		s.Close()
		t.Fatalf("ReadUpdateURL while open = %q", got)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	// While Store is closed (offline):
	if got := ReadUpdateURL(dir); got != "https://updates.example.test/update.json" {
		t.Fatalf("ReadUpdateURL while closed = %q", got)
	}
}
