package state

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestVaultRotationAndBinding(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	original := s.vault.source
	value := []byte(rand.Text())
	first, second := ref{"test", "account", "first"}, ref{"test", "account", "second"}
	if err = s.change("tester", "test", "test", func(tx *sql.Tx) error { return s.vault.put(tx, first, value) }); err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	if err = s.db.QueryRow("SELECT ciphertext FROM secrets").Scan(&sealed); err != nil || bytes.Contains(sealed, value) {
		t.Fatal("invalid ciphertext")
	}
	if _, err = s.vault.cipher.Open(nil, nil, sealed, second.aad()); err == nil {
		t.Fatal("swapped field accepted")
	}
	if err = s.RotateKey("tester"); err != nil {
		t.Fatal(err)
	}
	if s.vault.source == original {
		t.Fatal("key did not rotate")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.change("tester", "test", "test", func(tx *sql.Tx) error {
		got, err := s.vault.get(tx, first)
		if err != nil || !bytes.Equal(got, value) {
			t.Fatal("failed to read rotated secret")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE secrets SET ciphertext=x'00'"); err != nil {
		t.Fatal(err)
	}
	before := s.vault.source
	if err = s.RotateKey("tester"); err == nil || before != s.vault.source {
		t.Fatal("rotation committed with damaged secret")
	}
	files, err := filepath.Glob(filepath.Join(dir, "master-*.key"))
	if err != nil || len(files) != 1 || filepath.Base(files[0]) != before {
		t.Fatalf("failed rotation left %d key files: %v", len(files), err)
	}
	s.Close()
	if err = os.Remove(filepath.Join(dir, before)); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(dir, ""); err == nil {
		s.Close()
		t.Fatal("missing key replaced")
	}
}
func TestExternalKey(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data")
	name, err := writeKey(root, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEOSCO_MASTER_KEY_FILE", filepath.Join(root, name))
	s, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if !s.ExternalKey() || s.RotateKey("tester") == nil {
		t.Fatal("expected external ownership")
	}
	s.Close()
	t.Setenv("NEOSCO_MASTER_KEY_FILE", "")
	if s, err = Open(dir, ""); err == nil {
		s.Close()
		t.Fatal("missing external key accepted")
	}
	other := make([]byte, 32)
	rand.Read(other)
	name, err = writeKey(root, other)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEOSCO_MASTER_KEY_FILE", filepath.Join(root, name))
	if s, err = Open(dir, ""); err == nil {
		s.Close()
		t.Fatal("incorrect key accepted")
	}
}
