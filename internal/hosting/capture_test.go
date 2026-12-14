package hosting

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "capture-output" {
		if Capture(os.Stdin, os.Args[2], 50<<20) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func TestCapture(t *testing.T) {
	log := filepath.Join(t.TempDir(), "test.log")
	if err := Capture(strings.NewReader("[\"test-value\"]\n"+strings.Repeat("item test-value\n", 8)), log, 20); err != nil {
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
	if err := Capture(strings.NewReader("[]\n"+strings.Repeat("x", 2<<20)+"\nnext\n"), log, 50<<20); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(log)
	if err != nil || string(b) != "[oversized line omitted]\nnext\n" {
		t.Fatal("lost output after large line")
	}
}
