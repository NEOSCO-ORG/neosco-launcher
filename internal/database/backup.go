package database

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/shirou/gopsutil/v4/disk"
	"modernc.org/sqlite"
)

var ErrStorage = errors.New("check available disk space and backup directory permissions")
var ErrVerify = errors.New("backup verification failed. Check the file, checksum and original passphrase")
var ErrBackup = errors.New("database operation failed. Check availability and active connections")
var ErrPassword = errors.New("use a backup passphrase of at least 16 characters")

func space(dir string, needed int64) error {
	usage, err := disk.Usage(dir)
	if err != nil || needed < 0 || uint64(needed) > usage.Free || usage.Free-uint64(needed) < 64<<20 {
		return ErrStorage
	}
	return nil
}

func (t Target) Backup(ctx context.Context, password string) (state.Snapshot, error) {
	var item state.Snapshot
	if t.Path == "" || !t.valid() {
		return item, state.ErrInvalid
	}
	var recipient age.Recipient
	if password != "" {
		if utf8.RuneCountInString(password) < 16 {
			return item, ErrPassword
		}
		key, err := age.NewScryptRecipient(password)
		if err != nil {
			return item, ErrPassword
		}
		key.SetWorkFactor(16)
		recipient = key
	}
	return t.backup(ctx, recipient)
}
func (t Target) backup(ctx context.Context, recipient age.Recipient) (state.Snapshot, error) {
	var item state.Snapshot
	if t.Path == "" || !t.valid() {
		return item, state.ErrInvalid
	}
	parent := filepath.Join(filepath.Dir(t.Path), "backups")
	if err := os.MkdirAll(parent, 0700); err != nil {
		return item, ErrStorage
	}
	needed, err := t.estimate(ctx)
	if err != nil {
		return item, err
	}
	if needed > 1<<61 || space(parent, 2*needed) != nil {
		return item, ErrStorage
	}
	stage, err := os.MkdirTemp(parent, ".staging-")
	if err != nil {
		return item, ErrStorage
	}
	defer os.RemoveAll(stage)
	raw := filepath.Join(stage, "snapshot.db")
	if t.Profile.Engine == "sqlite" {
		if err = t.copySQLite(ctx, raw, false); err != nil {
			return item, ErrBackup
		}
		if err = t.integrity(ctx, raw); err != nil {
			return item, ErrVerify
		}

	} else {
		f, err := os.OpenFile(raw, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return item, ErrStorage
		}
		err = t.native(ctx, stage, nil, f)
		closeErr := f.Close()
		if err != nil {
			return item, err
		}
		info, err := os.Stat(raw)
		if err != nil || closeErr != nil || info.Size() == 0 || space(stage, info.Size()) != nil {
			return item, ErrStorage
		}
	}
	file, err := os.Open(raw)
	if err != nil {
		return item, ErrStorage
	}
	defer file.Close()
	output, err := os.OpenFile(filepath.Join(stage, "payload"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return item, ErrStorage
	}
	defer output.Close()
	hash := sha256.New()
	var writer io.Writer = io.MultiWriter(output, hash)
	var encrypted io.WriteCloser
	if recipient != nil {
		encrypted, err = age.Encrypt(writer, recipient)
		if err != nil {
			return item, ErrBackup
		}
		writer = encrypted
	}
	if _, err = io.Copy(writer, file); err != nil {
		return item, ErrStorage
	}
	if encrypted != nil {
		if err = encrypted.Close(); err != nil {
			return item, ErrStorage
		}
	}
	size, err := output.Seek(0, io.SeekCurrent)
	if err != nil || size == 0 || output.Sync() != nil || output.Close() != nil || file.Close() != nil || os.Remove(raw) != nil {
		return item, ErrStorage
	}
	item = state.Snapshot{Destination: t.destination(), ID: rand.Text(), Created: time.Now().UTC(), Digest: fmt.Sprintf("%x", hash.Sum(nil)), Size: size, Encrypted: recipient != nil}
	if err = os.WriteFile(filepath.Join(stage, "payload.sha256"), []byte(item.Digest+"\n"), 0600); err != nil {
		return item, ErrStorage
	}
	if ctx.Err() != nil {
		return item, ctx.Err()
	}
	if err = os.Rename(stage, filepath.Join(parent, item.ID)); err != nil {
		return item, ErrStorage
	}
	return item, nil
}

// Restore authenticates and checks a complete private copy before opening
// the destination for writes. The SQLite backup API owns the write transaction.
func (t Target) Restore(ctx context.Context, item state.Snapshot, password string) error {
	if t.Path == "" || !t.valid() || !filepath.IsLocal(item.ID) || filepath.Base(item.ID) != item.ID || item.Size < 1 {
		return state.ErrInvalid
	}
	if item.Destination != t.destination() {
		return ErrDestination
	}
	parent := filepath.Join(filepath.Dir(t.Path), "backups")
	dir := filepath.Join(parent, item.ID)
	if space(parent, 2*item.Size) != nil {
		return ErrStorage
	}
	sidecar, err := os.ReadFile(filepath.Join(dir, "payload.sha256"))
	if err != nil || strings.TrimSpace(string(sidecar)) != item.Digest {
		return ErrVerify
	}
	file, err := os.Open(filepath.Join(dir, "payload"))
	if err != nil {
		return ErrVerify
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != item.Size {
		return ErrVerify
	}
	hash := sha256.New()
	var reader io.Reader = io.TeeReader(file, hash)
	if item.Encrypted {
		if password == "" {
			return ErrVerify
		}
		key, err := age.NewScryptIdentity(password)
		if err != nil {
			return ErrVerify
		}
		key.SetMaxWorkFactor(16)
		identity, err := unseal(key, item.Wrapped)
		if err != nil {
			return ErrVerify
		}
		reader, err = age.Decrypt(reader, identity)
		if err != nil {
			return ErrVerify
		}
	} else if password != "" {
		return ErrVerify
	}
	stage, err := os.MkdirTemp(parent, ".restore-")
	if err != nil {
		return ErrStorage
	}
	defer os.RemoveAll(stage)
	raw := filepath.Join(stage, "snapshot.db")
	out, err := os.OpenFile(raw, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrStorage
	}
	n, err := io.Copy(out, reader)
	if errors.Join(err, out.Sync(), out.Close()) != nil || n == 0 || fmt.Sprintf("%x", hash.Sum(nil)) != item.Digest {
		return ErrVerify
	}
	if t.Profile.Engine != "sqlite" {
		if err = t.empty(ctx); err != nil {
			return err
		}
		f, err := os.Open(raw)
		if err != nil {
			return ErrStorage
		}
		defer f.Close()
		return t.native(ctx, stage, f, nil)
	}
	if err = t.integrity(ctx, raw); err != nil {
		return ErrVerify
	}
	if err = t.copySQLite(ctx, raw, true); err != nil {
		return ErrBackup
	}
	return nil
}
func (t Target) integrity(ctx context.Context, path string) error {
	t.Path = path
	db, err := t.open(true)
	if err != nil {
		return err
	}
	defer db.Close()
	var result string
	if err = db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil || result != "ok" {
		return ErrVerify
	}
	return nil
}
func (t Target) copySQLite(ctx context.Context, path string, restore bool) error {
	db, err := t.open(!restore)
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Raw(func(driver any) error {
		c := driver.(interface {
			NewBackup(string) (*sqlite.Backup, error)
			NewRestore(string) (*sqlite.Backup, error)
		})
		var backup *sqlite.Backup
		var err error
		if restore {
			backup, err = c.NewRestore(path)
		} else {
			backup, err = c.NewBackup(path)
		}
		if err != nil {
			return err
		}
		for more := true; more && err == nil; {
			if err = ctx.Err(); err != nil {
				break
			}
			more, err = backup.Step(128)
		}
		return errors.Join(err, backup.Finish())
	})
}
