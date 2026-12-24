package hosting

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

// Never follow an unexpected link out of the state directory during cleanup.
func (h *Host) clearSlot(port int) error {
	if !h.db.Ports().ProcessPort(port) {
		return ErrConfiguration
	}
	root, err := os.OpenRoot(h.db.DataDir())
	if err != nil {
		return err
	}
	defer root.Close()
	st, err := root.Lstat("process-files")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !st.IsDir() {
		return ErrConfiguration
	}
	return root.RemoveAll(filepath.Join("process-files", strconv.Itoa(port)))
}

func (h *Host) fileSlot(port int) string {
	return filepath.Join(h.db.DataDir(), "process-files", strconv.Itoa(port))
}

// Slots are reserved by the process lifecycle lock. A unique subdirectory
// prevents a late waiter from removing files belonging to the next process.
func (h *Host) materialize(port int, names []string, values map[string]string) (string, error) {
	slot, err := filepath.Abs(h.fileSlot(port))
	if err != nil {
		return "", err
	}
	if err = h.clearSlot(port); err != nil {
		return "", err
	}
	if len(names) == 0 {
		return "", nil
	}
	if err = os.MkdirAll(slot, 0700); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(slot, "run-")
	if err != nil {
		return "", err
	}
	for _, name := range names {
		value, ok := values[name]
		if !ok {
			os.RemoveAll(dir)
			return "", state.ErrStale
		}
		// The variable name is never used as a filesystem path.
		f, err := os.CreateTemp(dir, "value-")
		if err == nil {
			_, err = f.WriteString(value)
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			os.RemoveAll(dir)
			return "", err
		}
		values[name] = f.Name()
	}
	return dir, nil
}
func (h *Host) retire(p state.Process, policy state.Supervision) error {
	return h.retireCtx(context.Background(), p, policy)
}

func (h *Host) retireCtx(ctx context.Context, p state.Process, policy state.Supervision) error {
	if err := terminateWithCtx(ctx, p, policy); err != nil {
		return err
	}
	if err := h.clearSlot(p.Port); err != nil {
		h.db.RecordOutcome("launcher", "process.files-cleanup-failed", strconv.Itoa(p.Port), state.OutcomeFailure)
	}
	return nil
}
