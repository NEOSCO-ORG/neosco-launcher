package hosting

import (
	"bufio"
	"compress/gzip"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "capture-output" {
		if Capture(os.Stdin, os.Args[2]) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func TestCapture(t *testing.T) {
	log := filepath.Join(t.TempDir(), "test.log")
	settings := captureSettings{[]string{"test-value"}, state.Config{}.LogPolicy()}
	if err := captureLines(bufio.NewReader(strings.NewReader(strings.Repeat("item test-value\n", 8))), log, settings, 20); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(log + "*")
	if err != nil || len(files) != 6 {
		t.Fatal("incorrect retention", len(files))
	}
	for _, file := range files {
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var r io.Reader = f
		if file != log {
			gz, err := gzip.NewReader(f)
			if err != nil {
				t.Fatal(err)
			}
			defer gz.Close()
			r = gz
		}
		data, err := io.ReadAll(r)
		if err != nil || string(data) != "item [redacted]\n" {
			t.Fatal("unexpected log content")
		}
	}
}

func TestOversizeLine(t *testing.T) {
	log := filepath.Join(t.TempDir(), "app.log")
	if err := Capture(strings.NewReader(`{"Policy":{"SizeMiB":50,"Retain":5}}`+"\n"+strings.Repeat("x", 2<<20)+"\nnext\n"), log); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(log)
	if err != nil || string(b) != "[oversized line omitted]\nnext\n" {
		t.Fatal("lost output after large line")
	}
}

func TestChangeLogPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	run := func(line string, keep int, compress bool) {
		t.Helper()
		cfg := captureSettings{[]string{"hidden"}, state.LogPolicy{SizeMiB: 1, Retain: keep, Compress: compress}}
		if err := captureLines(bufio.NewReader(strings.NewReader(line+" hidden\n")), path, cfg, 1); err != nil {
			t.Fatal(err)
		}
	}
	run("one", 4, true)
	run("two", 4, true)
	run("three", 4, false)
	run("four", 2, false)
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 3 {
		t.Fatal("retention after shrinking", files, err)
	}
	for suffix, line := range map[string]string{"": "four", ".1": "three", ".2": "two"} {
		b, err := os.ReadFile(path + suffix)
		if err != nil || string(b) != line+" [redacted]\n" {
			t.Fatal("incorrect archive", suffix, err)
		}
	}
	run("five", 2, true)
	if b, err := os.ReadFile(path + ".2"); err != nil || string(b) != "three [redacted]\n" {
		t.Fatal("lost previous format", err)
	}
	if _, err = os.Stat(path + ".1.gz"); err != nil {
		t.Fatal(err)
	}
	if err = Capture(strings.NewReader("{\"Policy\":{\"Retain\":0}}\nsecret\n"), path); err != state.ErrInvalid {
		t.Fatal("invalid policy accepted")
	}
}
