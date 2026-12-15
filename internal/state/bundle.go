package state

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
)

const bundleMagic = "Neosco Launcher state v1\n"
const maxSnapshot = 4 << 30

var errBundle = errors.New("invalid or incomplete recovery bundle, check the passphrase, master key and file")

// RawBackup exports only SQLite. The operator must separately retain
// the master key generation matching this snapshot.
func (s *Store) RawBackup(path string) error {
	s.vault.RLock()
	defer s.vault.RUnlock()
	dir, err := os.MkdirTemp(filepath.Dir(path), ".snapshot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	snapshot := filepath.Join(dir, "snapshot.db")
	if _, err = s.db.Exec("VACUUM INTO ?", snapshot); err != nil {
		return err
	}
	if err = os.Chmod(snapshot, 0600); err != nil {
		return err
	}
	// Publish only a complete file and never replace an existing path.
	if err = os.Link(snapshot, path); err != nil {
		return err
	}
	return s.Record("local-console", "state.backup.raw", "launcher")
}

// Backup writes a portable age stream with a versioned header followed by one
// SQLite snapshot. An externally managed key never leaves its original file.
func (s *Store) Backup(path, password string) error {
	if utf8.RuneCountInString(password) < 16 {
		return errors.New("choose a recovery passphrase of at least 16 characters")
	}
	recipient, err := age.NewScryptRecipient(password)
	if err != nil {
		return err
	}
	recipient.SetWorkFactor(16)
	v := &s.vault
	v.RLock()
	defer v.RUnlock()
	dir, err := os.MkdirTemp(v.dir, ".snapshot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	snapshot := filepath.Join(dir, "snapshot.db")
	if _, err = s.db.Exec("VACUUM INTO ?", snapshot); err != nil {
		return err
	}
	src, err := os.Open(snapshot)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxSnapshot {
		return errors.New("state snapshot exceeds 4 GiB")
	}
	dst, err := os.OpenFile(path, os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		dst.Close()
		if !ok {
			os.Remove(path)
		}
	}()
	stream, err := age.Encrypt(dst, recipient)
	if err != nil {
		return err
	}
	key := v.key
	if v.source == "external" {
		key = nil
	}
	header := append([]byte(bundleMagic), byte(len(key)))
	header = append(header, key...)
	header = binary.BigEndian.AppendUint64(header, uint64(info.Size()))
	if _, err = stream.Write(header); err != nil {
		return err
	}
	if _, err = io.CopyN(stream, src, info.Size()); err != nil {
		return err
	}
	if err = errors.Join(stream.Close(), dst.Sync(), dst.Close()); err != nil {
		return err
	}
	ok = true
	return s.Record("local-console", "state.backup", "launcher")
}

func Restore(dir, path, password string) error {
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return errors.New("choose a new data directory for restore")
	}
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer src.Close()
	id, err := age.NewScryptIdentity(password)
	if err != nil {
		return errBundle
	}
	id.SetMaxWorkFactor(16)
	stream, err := age.Decrypt(src, id)
	if err != nil {
		return errBundle
	}
	header := make([]byte, len(bundleMagic)+1)
	if _, err = io.ReadFull(stream, header); err != nil || string(header[:len(bundleMagic)]) != bundleMagic {
		return errBundle
	}
	keySize := header[len(bundleMagic)]
	if keySize != 32 && keySize != 0 {
		return errBundle
	}
	key := make([]byte, keySize)
	if _, err = io.ReadFull(stream, key); err != nil {
		return errBundle
	}
	var size uint64
	if binary.Read(stream, binary.BigEndian, &size) != nil || size == 0 || size > maxSnapshot {
		return errBundle
	}
	stage, err := os.MkdirTemp(filepath.Dir(filepath.Clean(dir)), ".restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	file := filepath.Join(stage, "state.db")
	dst, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.CopyN(dst, stream, int64(size))
	if err = errors.Join(err, dst.Sync(), dst.Close()); err != nil {
		return errBundle
	}
	// Force final chunk authentication and reject trailing payloads.
	var extra [1]byte
	if n, e := stream.Read(extra[:]); n != 0 || e != io.EOF {
		return errBundle
	}
	if err = validateSnapshot(file, stage, key); err != nil {
		return err
	}
	store, err := Open(stage, "")
	if err != nil {
		return err
	}
	err = store.change("local-console", "state.restore", "launcher", func(tx *sql.Tx) error {
		// An always-start process ignores a cleared active slot. Keep its
		// environment paused until the operator explicitly resumes it.
		_, err := tx.Exec(`DELETE FROM secrets WHERE scope='telemetry';
			DELETE FROM scrape_access;
			DELETE FROM telegram_receiver;
			DELETE FROM process_cleanup;
			UPDATE settings SET audit_mode='keep';
			UPDATE environments SET paused=1 WHERE key IN (
				SELECT environment FROM applications
				WHERE json_extract(desired,'$.kind')='process'
				  AND json_extract(supervision,'$.startup')='always'
			);
			UPDATE applications SET resume_config=NULL,stopping=0,recovery='{}',active=NULL,
				active_port=0,job='',pid=0,started=0,executable=''`)
		return err
	})
	if err = errors.Join(err, store.Close()); err != nil {
		return err
	}
	return os.Rename(stage, dir)
}

func validateSnapshot(path, dir string, key []byte) error {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer db.Close()
	var check, source string
	var app, version int
	if db.QueryRow("PRAGMA application_id").Scan(&app) != nil || app != applicationID ||
		db.QueryRow("PRAGMA user_version").Scan(&version) != nil || version < 3 || version > SchemaVersion ||
		db.QueryRow("PRAGMA integrity_check").Scan(&check) != nil || check != "ok" ||
		db.QueryRow("SELECT source FROM key_info WHERE id=1").Scan(&source) != nil {
		return errBundle
	}
	if len(key) == 0 {
		if source != "external" {
			return errBundle
		}
		return nil
	}
	if !filepath.IsLocal(source) || filepath.Base(source) != source || !strings.HasPrefix(source, "master-") || !strings.HasSuffix(source, ".key") {
		return errBundle
	}
	name, err := writeKey(dir, key)
	if err != nil {
		return err
	}
	return os.Rename(filepath.Join(dir, name), filepath.Join(dir, source))
}
