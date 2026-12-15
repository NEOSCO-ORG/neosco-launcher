package runtimes

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestInventory(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	write := func(name, value string) {
		name = filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(value), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"node", "java"} {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		write(filepath.Join("bin", name), "fixture")
	}
	write("release", "IMPLEMENTOR=\"Eclipse Adoptium\"\r\nJAVA_VERSION=\"21.0.3\"\n")
	write("include/node/node_version.h", "#define NODE_MAJOR_VERSION 20\n#define NODE_MINOR_VERSION 12\n#define NODE_PATCH_VERSION 1\n")
	items := discover([]string{bin, bin, ".", ""})
	if len(items) != 2 || items[0].Version != "21.0.3" || items[0].Provider != "java" || items[1].Version != "20.12.1" {
		t.Fatal(items)
	}
	write("release", "JAVA_VERSION=\"bad data\"")
	if items := discover([]string{bin}); len(items) != 2 || items[0].Version != "" {
		t.Fatal("unknown version")
	}
}
