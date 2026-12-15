//go:build windows

package update

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReplaceAfterWindowsFileLock(t *testing.T) {
	dir := t.TempDir()
	source, target := filepath.Join(dir, "candidate"), filepath.Join(dir, "installed")
	for path, content := range map[string]string{source: "new", target: "old"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// os.Open allows readers and writers but does not share delete access.
	held, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := os.Rename(source, target); err == nil {
		t.Fatal("expected the open handle to block replacement")
	}
	released := make(chan error, 1)
	time.AfterFunc(250*time.Millisecond, func() { released <- held.Close() })
	err = replaceFile(source, target)
	if closeErr := <-released; closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "new" {
		t.Fatal("replacement did not complete", err)
	}
}
