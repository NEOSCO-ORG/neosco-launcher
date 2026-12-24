package hosting

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type captureSettings struct {
	Values []string
	Policy state.LogPolicy
}

// The log reader outlives the engine. Its only input is a private pipe,
// initialized with the values to redact before handing it to the process.
func (h *Host) logPipe(path string, values []string, policy state.LogPolicy) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	if err = file.Close(); err != nil {
		return nil, err
	}
	exe, err := h.captureExecutable()
	if err != nil {
		return nil, err
	}
	in, out, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	logger := exec.Command(exe, "capture-output", path)
	logger.Stdin = in
	detach(logger)
	if err = logger.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, err
	}
	// Close the parent's read end before writing so that if capture-output
	// exits early, Encode fails with EPIPE/ERROR_BROKEN_PIPE instead of
	// deadlocking on a full pipe buffer.
	in.Close()
	go logger.Wait()
	if err = json.NewEncoder(out).Encode(captureSettings{values, policy}); err != nil {
		out.Close()
		return nil, err
	}
	return out, nil
}

func Capture(input io.Reader, path string) error {
	reader := bufio.NewReader(input)
	config, err := reader.ReadBytes('\n')
	if err != nil {
		return err
	}
	var settings captureSettings
	if err = json.Unmarshal(config, &settings); err != nil {
		return err
	}
	if !settings.Policy.Valid() {
		return state.ErrInvalid
	}
	return captureLines(reader, path, settings, int64(settings.Policy.SizeMiB)<<20)
}

func captureLines(reader *bufio.Reader, path string, settings captureSettings, limit int64) error {
	values := settings.Values
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	open := func() (*os.File, error) { return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600) }
	dst, err := open()
	if err != nil {
		return err
	}
	defer func() {
		if dst != nil {
			dst.Close()
		}
	}()
	st, err := dst.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	nextRotate := limit
	for {
		var line []byte
		oversized := false
		for {
			chunk, more, err := reader.ReadLine()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			if len(line)+len(chunk) > 1<<20 {
				oversized = true
			}
			if !oversized {
				line = append(line, chunk...)
			}
			if !more {
				break
			}
		}
		if oversized {
			line = []byte("[oversized line omitted]")
		}
		for _, value := range values {
			if value != "" {
				line = bytes.ReplaceAll(line, []byte(value), []byte("[redacted]"))
			}
		}
		if size > 0 && size+int64(len(line))+1 > nextRotate {
			closeErr := dst.Close()
			dst = nil
			if closeErr == nil {
				if rotErr := rotate(path, settings.Policy); rotErr == nil {
					size = 0
					nextRotate = limit
				} else {
					// Keep draining the pipe instead of exiting and breaking the
					// application's stdout/stderr handle; retry rotation after
					// another limit window.
					nextRotate = size + limit
				}
			} else {
				nextRotate = size + limit
			}
			dst, err = open()
			if err != nil {
				return err
			}
		}
		n, err := dst.Write(append(line, '\n'))
		if err != nil {
			return err
		}
		size += int64(n)
	}
}

func retryFileOp(op func() error) error {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		if err = op(); err == nil || errors.Is(err, os.ErrNotExist) {
			return err
		}
		time.Sleep(time.Duration(attempt+1) * 40 * time.Millisecond)
	}
	return err
}

// Prepare the complete archive before retiring any old output. Numbering is
// shared by plain and compressed archives, including across policy changes.
func rotate(path string, p state.LogPolicy) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".archive-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	in, err := os.Open(path)
	if err != nil {
		tmp.Close()
		return err
	}
	suffix := ""
	if p.Compress {
		suffix = ".gz"
		gz := gzip.NewWriter(tmp)
		_, err = io.Copy(gz, in)
		err = errors.Join(err, gz.Close())
	} else {
		_, err = io.Copy(tmp, in)
	}
	if err = errors.Join(err, in.Close(), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	archive := func(i int) string { return path + "." + strconv.Itoa(i) }
	for i := state.MaxLogArchives; i > 0; i-- {
		for _, ext := range []string{"", ".gz"} {
			source := archive(i) + ext
			if i >= p.Retain {
				err = retryFileOp(func() error { return os.Remove(source) })
			} else {
				target := archive(i+1) + ext
				err = retryFileOp(func() error { return os.Rename(source, target) })
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if err = retryFileOp(func() error { return os.Rename(tmp.Name(), archive(1)+suffix) }); err != nil {
		return err
	}
	return retryFileOp(func() error { return os.Truncate(path, 0) })
}
