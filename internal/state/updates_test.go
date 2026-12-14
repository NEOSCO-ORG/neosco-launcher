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
	events, err := s.Audit()
	if err != nil || len(events) == 0 || events[0].Action != "update.configure" || !strings.Contains(events[0].Target, "12h") {
		t.Fatal("update config audit", events, err)
	}
}
