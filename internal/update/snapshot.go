package update

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
	"modernc.org/sqlite"
)

// SQLite's backup API includes committed WAL pages. Restoring through the
// same API keeps the database and its journal consistent on every platform.
type backupConn interface {
	NewBackup(string) (*sqlite.Backup, error)
	NewRestore(string) (*sqlite.Backup, error)
}

func snapshotState(dir, snapshot string, restore bool) error {
	lock := flock.New(filepath.Join(dir, "engine.lock"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	held, err := lock.TryLockContext(ctx, 100*time.Millisecond)
	if err != nil || !held {
		return fmt.Errorf("cannot obtain exclusive access to launcher state: %w", errors.Join(err, errors.New("engine lock unavailable")))
	}
	defer lock.Unlock()
	path := filepath.Join(dir, "state.db")
	for _, file := range []string{path, snapshot} {
		info, err := os.Lstat(file)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() == 0 && (file == path || restore) {
			return errors.New("invalid launcher state file")
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Raw(func(raw any) error {
		driver, ok := raw.(backupConn)
		if !ok {
			return errors.New("SQLite backup API unavailable")
		}
		var backup *sqlite.Backup
		var err error
		if restore {
			backup, err = driver.NewRestore(snapshot)
		} else {
			backup, err = driver.NewBackup(snapshot)
		}
		if err != nil {
			return err
		}
		more, err := backup.Step(-1)
		if more && err == nil {
			err = errors.New("incomplete launcher state copy")
		}
		return errors.Join(err, backup.Finish())
	})
}

func saveSnapshot(dir string) (string, error) {
	f, err := os.CreateTemp(Dir(dir), "state-before-update-*.db")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err = f.Close(); err == nil {
		err = snapshotState(dir, name, false)
	}
	if err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}
