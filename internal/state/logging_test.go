package state

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestLauncherLogLevelState(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	level, err := s.LogLevel()
	if err != nil || level != "info" {
		t.Fatal("default log level", level, err)
	}
	if err = s.SetLogLevel("owner", "trace"); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid log level accepted", err)
	}
	if err = s.SetLogLevel("owner", "debug"); err != nil {
		t.Fatal(err)
	}
	level, err = s.LogLevel()
	if err != nil || level != "debug" {
		t.Fatal("saved log level", level, err)
	}
	events, err := s.Audit()
	if err != nil || len(events) == 0 || events[0].Action != "logging.level" || events[0].Target != "debug" {
		t.Fatal("log level audit", events, err)
	}
}
