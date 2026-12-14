// Package launcherlog configures structured, persisted launcher logging.
package launcherlog

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	MaxBytes  = 5 << 20
	KeepFiles = 3
)

var levelVar = new(slog.LevelVar)

var ErrLevel = errors.New("choose debug, info, warn or error")

func Parse(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info", "":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, ErrLevel
	}
}

// SetLevel changes the active process level atomically.
func SetLevel(level string) error {
	parsed, err := Parse(level)
	if err != nil {
		return err
	}
	levelVar.Set(parsed)
	return nil
}

func Level() string {
	switch levelVar.Level() {
	case slog.LevelDebug:
		return "debug"
	case slog.LevelWarn:
		return "warn"
	case slog.LevelError:
		return "error"
	default:
		return "info"
	}
}

func Path(dir string) string { return filepath.Join(dir, "logs", "launcher.log") }

type rotatingWriter struct {
	mu     sync.Mutex
	path   string
	max    int64
	keep   int
	file   *os.File
	size   int64
	closed bool
}

func openRotating(path string, max int64, keep int) (*rotatingWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &rotatingWriter{path: path, max: max, keep: keep, file: f, size: info.Size()}, nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return 0, os.ErrClosed
	}
	if w.max > 0 && w.size > 0 && w.size+int64(len(p)) > w.max {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingWriter) rotate() error {
	if err := w.file.Close(); err != nil {
		return err
	}
	for i := w.keep; i >= 1; i-- {
		from := w.path
		if i > 1 {
			from += "." + strconv.Itoa(i-1)
		}
		to := w.path + "." + strconv.Itoa(i)
		if err := os.Remove(to); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(from, to); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	w.file = f
	w.size = 0
	return nil
}

func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	return errors.Join(w.file.Sync(), w.file.Close())
}

// Open writes structured JSON lines to stderr and a rotating file. The close
// callback releases the log file without replacing the default logger.
func Open(dir, level string) (func() error, error) {
	if err := SetLevel(level); err != nil {
		return nil, err
	}
	writer, err := openRotating(Path(dir), MaxBytes, KeepFiles)
	if err != nil {
		return nil, err
	}
	handler := slog.NewJSONHandler(io.MultiWriter(os.Stderr, writer), &slog.HandlerOptions{Level: levelVar})
	slog.SetDefault(slog.New(handler))
	return writer.Close, nil
}

// NewWriter exposes the same rotating writer for focused tests.
func newWriter(path string, max int64, keep int) (*rotatingWriter, error) {
	return openRotating(path, max, keep)
}
