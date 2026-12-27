package state

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

type vault struct {
	sync.RWMutex
	dir, source string
	key         []byte
	cipher      cipher.AEAD
}

// Bind every value to its exact row and purpose. The random nonce is prefixed
// to the ciphertext by NewGCMWithRandomNonce.
type ref struct{ Scope, Owner, Field string }

func (r ref) aad() []byte { b, _ := json.Marshal(r); return b }

var proofRef = ref{"launcher", "installation", "key"}
var errKey = errors.New("cannot unlock private state, check the original master key and file permissions")

func makeCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func readKey(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 128 || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
		return nil, errKey
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errKey
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != 32 {
		return nil, errKey
	}
	return key, nil
}
func writeKey(dir string, key []byte) (string, error) {
	name := "master-" + rand.Text() + ".key"
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}()
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n")
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" {
		directory, err := os.Open(dir)
		if err != nil {
			return "", err
		}
		if err = errors.Join(directory.Sync(), directory.Close()); err != nil {
			return "", err
		}
	}
	complete = true
	return name, nil
}
func (s *Store) loadVault(dir string) error {
	v := &s.vault
	v.dir = dir
	var proof []byte
	err := s.db.QueryRow("SELECT source,proof FROM key_info WHERE id=1").Scan(&v.source, &proof)
	fresh := errors.Is(err, sql.ErrNoRows)
	if err != nil && !fresh {
		return err
	}
	path := os.Getenv("NEOSCO_MASTER_KEY_FILE")
	if fresh {
		var count int
		if err = s.db.QueryRow("SELECT count(*) FROM secrets").Scan(&count); err != nil || count != 0 {
			return errKey
		}
		if path != "" {
			v.source = "external"
		} else {
			key := make([]byte, 32)
			rand.Read(key)
			v.source, err = writeKey(dir, key)
			if err != nil {
				return err
			}
		}
	}
	if v.source != "external" {
		if path != "" || !filepath.IsLocal(v.source) || filepath.Base(v.source) != v.source || !strings.HasPrefix(v.source, "master-") || !strings.HasSuffix(v.source, ".key") {
			return errKey
		}
		path = filepath.Join(dir, v.source)
	}
	v.key, err = readKey(path)
	if err != nil {
		return err
	}
	v.cipher, err = makeCipher(v.key)
	if err != nil {
		return err
	}
	if fresh {
		_, err = s.db.Exec("INSERT INTO key_info VALUES(1,?,?)", v.source, v.cipher.Seal(nil, nil, nil, proofRef.aad()))
		return err
	}
	if _, err = v.cipher.Open(nil, nil, proof, proofRef.aad()); err != nil {
		return errKey
	}
	return nil
}
func (v *vault) put(tx *sql.Tx, r ref, value []byte) error {
	_, err := tx.Exec("INSERT INTO secrets(scope,owner,field,ciphertext) VALUES(?,?,?,?) ON CONFLICT(scope,owner,field) DO UPDATE SET ciphertext=excluded.ciphertext", r.Scope, r.Owner, r.Field, v.cipher.Seal(nil, nil, value, r.aad()))
	return err
}
func (v *vault) open(r ref, ciphertext []byte) ([]byte, error) {
	return v.cipher.Open(nil, nil, ciphertext, r.aad())
}
func (v *vault) get(tx *sql.Tx, r ref) ([]byte, error) {
	var b []byte
	if err := tx.QueryRow("SELECT ciphertext FROM secrets WHERE scope=? AND owner=? AND field=?", r.Scope, r.Owner, r.Field).Scan(&b); err != nil {
		return nil, err
	}
	return v.open(r, b)
}

func (s *Store) ExternalKey() bool {
	s.vault.RLock()
	defer s.vault.RUnlock()
	return s.vault.source == "external"
}

// The database selects a generation. Write and sync the new key before the
// transaction so a restart can always use the last committed generation.
func (s *Store) RotateKey(actor string) error {
	v := &s.vault
	v.Lock()
	defer v.Unlock()
	if v.source == "external" {
		return ErrInvalid
	}
	key := make([]byte, 32)
	rand.Read(key)
	next, err := makeCipher(key)
	if err != nil {
		return err
	}
	name, err := writeKey(v.dir, key)
	if err != nil {
		return err
	}
	err = s.change(actor, "key.rotate", "launcher", func(tx *sql.Tx) error {
		rows, err := tx.Query("SELECT scope,owner,field FROM secrets")
		if err != nil {
			return err
		}
		defer rows.Close()
		var refs []ref
		for rows.Next() {
			var r ref
			if err = rows.Scan(&r.Scope, &r.Owner, &r.Field); err != nil {
				return err
			}
			refs = append(refs, r)
		}
		if err = rows.Err(); err != nil {
			return err
		}
		for _, r := range refs {
			data, err := v.get(tx, r)
			if err != nil {
				return err
			}
			if _, err = tx.Exec("UPDATE secrets SET ciphertext=? WHERE scope=? AND owner=? AND field=?", next.Seal(nil, nil, data, r.aad()), r.Scope, r.Owner, r.Field); err != nil {
				return err
			}
		}
		_, err = tx.Exec("UPDATE key_info SET source=?,proof=? WHERE id=1", name, next.Seal(nil, nil, nil, proofRef.aad()))
		return err
	})
	if err != nil {
		// A commit error may leave the outcome uncertain. Only discard the
		// new key when the database still selects the previous generation.
		var selected string
		if s.db.QueryRow("SELECT source FROM key_info WHERE id=1").Scan(&selected) == nil && selected == v.source {
			err = errors.Join(err, os.Remove(filepath.Join(v.dir, name)))
		}
		return err
	}
	old := v.source
	v.source, v.key, v.cipher = name, key, next
	// Only retire the old file after the database commit succeeds.
	if err = os.Remove(filepath.Join(v.dir, old)); err != nil {
		return errors.New("key rotated but the retired key file could not be removed")
	}
	return nil
}
