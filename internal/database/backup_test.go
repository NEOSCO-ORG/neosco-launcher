package database

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestSQLiteRecovery(t *testing.T) {
	c := Target{Profile: state.Database{Key: "demo", Engine: "sqlite"}, Path: filepath.Join(t.TempDir(), "data.db")}
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(c.Check(ctx, true))
	write := func(text string) { t.Helper(); _, err := c.Run(ctx, Query{SQL: text, Write: true}); check(err) }
	read := func(want string) {
		t.Helper()
		r, err := c.Run(ctx, Query{SQL: "SELECT label FROM example"})
		check(err)
		if len(r.Rows) != 1 || *r.Rows[0][0] != want {
			t.Fatal("unexpected restored row")
		}
	}
	write("CREATE TABLE example (label TEXT)")
	original := rand.Text()
	write("INSERT INTO example VALUES ('" + original + "')")
	pass := rand.Text()
	if _, err := c.Backup(ctx, "short"); err != ErrPassword {
		t.Fatal("weak passphrase accepted")
	}
	first, err := c.Backup(ctx, pass)
	check(err)
	write("UPDATE example SET label='new'")
	next, err := c.Backup(ctx, "")
	check(err)
	for _, wrong := range []string{"", rand.Text()} {
		if err = c.Restore(ctx, first, wrong); err != ErrVerify {
			t.Fatal("invalid passphrase accepted", err)
		}
		read("new")
	}
	path := filepath.Join(filepath.Dir(c.Path), "backups", first.ID, "payload")
	data, err := os.ReadFile(path)
	check(err)
	if bytes.Contains(data, []byte(original)) || bytes.Contains(data, []byte(pass)) {
		t.Fatal("unencrypted backup")
	}
	data[len(data)-1] ^= 1
	check(os.WriteFile(path, data, 0600))
	if err = c.Restore(ctx, first, pass); err != ErrVerify {
		t.Fatal("corrupted data accepted")
	}
	read("new")
	data[len(data)-1] ^= 1
	check(os.WriteFile(path, data, 0600))
	check(c.Restore(ctx, first, pass))
	read(original)
	check(c.Restore(ctx, next, ""))
	read("new")
	check(os.WriteFile(path+".sha256", []byte(next.Digest), 0600))
	if err = c.Restore(ctx, first, pass); err != ErrVerify {
		t.Fatal("invalid sidecar accepted")
	}
	read("new")
	if err = space(filepath.Dir(path), 1<<62); err != ErrStorage {
		t.Fatal("disk preflight failed")
	}
}
