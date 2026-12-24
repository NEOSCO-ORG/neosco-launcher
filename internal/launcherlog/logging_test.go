package launcherlog

import (
	"bufio"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStructuredLoggingAndRuntimeLevel(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	closeLogs, err := Open(dir, "info")
	if err != nil {
		t.Fatal(err)
	}
	slog.Debug("suppressed.debug")
	slog.Info("kept.info", "operation", "check")
	if err = SetLevel("debug"); err != nil {
		t.Fatal(err)
	}
	if Level() != "debug" {
		t.Fatal("level not updated", Level())
	}
	slog.Debug("kept.debug")
	if err = SetLevel("warn"); err != nil {
		t.Fatal(err)
	}
	slog.Info("suppressed.info")
	slog.Warn("kept.warn")
	if err = SetLevel("bogus"); err == nil {
		t.Fatal("invalid level accepted")
	}
	if err = closeLogs(); err != nil {
		t.Fatal(err)
	}
	if err = SetLevel("info"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(Path(dir))
	if err != nil {
		t.Fatal(err)
	}
	var messages []string
	var levels []string
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		var row map[string]any
		if err = json.Unmarshal(scanner.Bytes(), &row); err != nil {
			t.Fatal("non-JSON log line", scanner.Text(), err)
		}
		messages = append(messages, row["msg"].(string))
		levels = append(levels, row["level"].(string))
	}
	if strings.Join(messages, ",") != "kept.info,kept.debug,kept.warn" {
		t.Fatal("unexpected log lines", messages)
	}
	if levels[0] != "INFO" || levels[1] != "DEBUG" || levels[2] != "WARN" {
		t.Fatal("unexpected levels", levels)
	}
}

func TestLogRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "launcher.log")
	w, err := newWriter(path, 20, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"aaaaaaaaaa\n", "bbbbbbbbbb\n", "cccccccccc\n", "dddddddddd\n"} {
		if _, err = w.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", ".1", ".2"} {
		data, err := os.ReadFile(path + name)
		if err != nil || len(data) == 0 {
			t.Fatal("missing rotated log", name, err)
		}
	}
	if _, err = os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatal("excess log archive remained")
	}
	if data, _ := os.ReadFile(path + ".2"); string(data) != "bbbbbbbbbb\n" {
		t.Fatal("oldest retained content", string(data))
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestResilientMultiWriterSurvivesBrokenSecondary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "launcher.log")
	w, err := newWriter(path, 1024, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	mw := &resilientMultiWriter{primary: w, secondary: failingWriter{}}
	msg := "{\"msg\":\"session0-ok\"}\n"
	n, err := mw.Write([]byte(msg))
	if err != nil || n != len(msg) {
		t.Fatalf("expected primary write to succeed despite broken secondary, n=%d err=%v", n, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != msg {
		t.Fatalf("expected %q in log file, got %q (err=%v)", msg, string(data), err)
	}
}
