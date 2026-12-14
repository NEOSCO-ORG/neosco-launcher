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
	"sort"
	"strconv"
)

// The log reader outlives the engine. Its only input is a private pipe,
// initialized with the values to redact before handing it to the process.
func logPipe(path string, values []string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	if err = file.Close(); err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	in, out, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer in.Close()
	logger := exec.Command(exe, "capture-output", path)
	logger.Stdin = in
	detach(logger)
	if err = logger.Start(); err != nil {
		out.Close()
		return nil, err
	}
	go logger.Wait()
	if err = json.NewEncoder(out).Encode(values); err != nil {
		out.Close()
		return nil, err
	}
	return out, nil
}

func Capture(input io.Reader, path string, limit int64) error {
	reader := bufio.NewReader(input)
	config, err := reader.ReadBytes('\n')
	if err != nil {
		return err
	}
	var values []string
	if err = json.Unmarshal(config, &values); err != nil {
		return err
	}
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
		if size > 0 && size+int64(len(line))+1 > limit {
			if err = dst.Close(); err != nil {
				return err
			}
			if err = rotate(path); err != nil {
				return err
			}
			dst, err = open()
			if err != nil {
				return err
			}
			size = 0
		}
		n, err := dst.Write(append(line, '\n'))
		if err != nil {
			return err
		}
		size += int64(n)
	}

}

func rotate(path string) error {
	previous := func(index int) string { return path + "." + strconv.Itoa(index) + ".gz" }
	for i := 4; i > 0; i-- {
		if err := os.Rename(previous(i), previous(i+1)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(previous(1), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(out)
	_, err = io.Copy(gz, in)
	if err = errors.Join(err, gz.Close(), out.Close()); err != nil {
		return err
	}
	return os.Truncate(path, 0)
}
