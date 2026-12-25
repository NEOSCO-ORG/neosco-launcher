package state

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
)

// Bound the integrity check on the read-only pool. Return only a verdict,
// since SQLite diagnostic text may include internal names and values.
func (s *Store) CheckStorage(ctx context.Context) bool {
	for _, name := range []string{"", "state.db"} {
		info, err := os.Lstat(filepath.Join(s.DataDir(), name))
		if err != nil || name == "" && !info.IsDir() || name != "" && !info.Mode().IsRegular() || name == "" && runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return false
		}
	}
	f, err := os.CreateTemp(s.DataDir(), ".check-")
	if err != nil {
		return false
	}
	closed := f.Close()
	if os.Remove(f.Name()) != nil || closed != nil {
		return false
	}
	var result string
	return s.readDB.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&result) == nil && result == "ok"
}
