package main

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestRawStateBackup(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	dir := filepath.Join(root, "private")
	dest := filepath.Join(root, "offline snapshot.db")
	args := []string{"backup", "--raw", "--data-dir", dir, "--file", dest}
	backup := func() error { return run(t.Context(), args, io.Discard) }
	if backup() == nil {
		t.Fatal("created missing source")
	}
	store, err := state.Open(dir, "")
	must(err)
	_, err = store.CreateEnvironment("operator", "demo", "Demo")
	must(err)
	secret := rand.Text()
	must(store.ConfigureAlert("operator", "save", state.AlertTarget{Name: "notify", Kind: "telegram"}, []byte(secret)))
	if backup() == nil {
		t.Fatal("accepted active engine")
	}
	must(store.Close())
	must(backup())
	before, err := os.ReadFile(dest)
	must(err)
	st, err := os.Stat(dest)
	must(err)
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		t.Fatal("snapshot permissions", st.Mode())
	}
	keys, err := filepath.Glob(filepath.Join(dir, "master-*.key"))
	must(err)
	if len(keys) != 1 {
		t.Fatal("missing original key")
	}
	key, err := os.ReadFile(keys[0])
	must(err)
	if bytes.Contains(before, []byte(secret)) || bytes.Contains(before, bytes.TrimSpace(key)) {
		t.Fatal("plaintext in snapshot")
	}
	if backup() == nil {
		t.Fatal("overwrote existing snapshot")
	}
	after, err := os.ReadFile(dest)
	must(err)
	if !bytes.Equal(before, after) {
		t.Fatal("existing backup changed")
	}
	db, err := sql.Open("sqlite", dest)
	must(err)
	defer db.Close()
	var integrity, env string
	var count int
	must(db.QueryRow("PRAGMA integrity_check").Scan(&integrity))
	must(db.QueryRow("SELECT key FROM environments").Scan(&env))
	must(db.QueryRow("SELECT COUNT(*) FROM secrets").Scan(&count))
	if integrity != "ok" || env != "demo" || count == 0 {
		t.Fatal("snapshot incomplete")
	}
}
