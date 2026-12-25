package releases

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrIntegrity = errors.New("release size or SHA-256 check failed")
	ErrArchive   = errors.New("unsupported or unsafe release archive")
	ErrLimit     = errors.New("release exceeds configured limits")
)

type Limits struct {
	Download, Expanded int64
	Files              int
}

var DefaultLimits = Limits{Download: 512 << 20, Expanded: 2 << 30, Files: 20000}

// Stage fetches one previously approved entry. The caller owns a successful
// staging directory. Errors remove only the private temporary work area.
func (c *Client) Stage(ctx context.Context, parent, repo string, a Artifact, limits Limits) (string, error) {
	if c.repository != "" && repo != c.repository {
		return "", ErrAccess
	}
	if !name.MatchString(repo) || !validPath(a.Path) || !digest.MatchString(a.SHA) || a.Size <= 0 {
		return "", ErrMetadata
	}
	if a.Size > limits.Download || limits.Expanded < 1 || limits.Files < 1 {
		return "", ErrLimit
	}
	req, err := http.NewRequestWithContext(ctx, "GET", c.artifactURL(repo, a.Path), nil)
	if err != nil {
		return "", ErrURL
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept-Encoding", "identity")
	client := *c.http
	client.Timeout = 5 * time.Minute
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrBlockedHost) {
			return "", ErrBlockedHost
		}
		return "", ErrConnect
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
	case 401:
		return "", ErrAuth
	case 403:
		return "", ErrAccess
	case 404:
		return "", ErrMissing
	default:
		if res.StatusCode/100 == 3 {
			return "", ErrRedirect
		}
		return "", ErrConnect
	}
	if res.ContentLength >= 0 && res.ContentLength != a.Size {
		return "", ErrIntegrity
	}
	archive, err := os.CreateTemp(parent, ".download-")
	if err != nil {
		return "", err
	}
	defer os.Remove(archive.Name())
	defer archive.Close()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(archive, hash), io.LimitReader(res.Body, a.Size+1))
	if err != nil || n != a.Size || hex.EncodeToString(hash.Sum(nil)) != a.SHA {
		return "", ErrIntegrity
	}
	if _, err = archive.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(parent, "release-")
	if err != nil {
		return "", err
	}
	if err = Extract(ctx, dir, a.Path, archive, n, limits, nil); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}
func validPath(path string) bool {
	if !fs.ValidPath(path) || path == "." || len(path) > 1024 || strings.ContainsAny(path, "\\%:?#\x00\r\n") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || !filepath.IsLocal(part) {
			return false
		}
	}
	return true
}

type extraction struct {
	root      *os.Root
	seen      map[string]bool
	remaining Limits
}

func (e *extraction) entry(path string, mode fs.FileMode, size int64, input io.Reader) error {
	e.remaining.Files--
	if e.remaining.Files < 0 || size > e.remaining.Expanded || size < 0 {
		return ErrLimit
	}
	if mode.IsDir() {
		path = strings.TrimSuffix(path, "/")
	}
	lower := strings.ToLower(path)
	if !validPath(path) || e.seen[lower] || mode&os.ModeSymlink != 0 || (!mode.IsRegular() && !mode.IsDir()) {
		return ErrArchive
	}
	e.seen[lower] = true
	local, err := filepath.Localize(path)
	if err != nil {
		return ErrArchive
	}
	if mode.IsDir() {
		if size != 0 {
			return ErrArchive
		}
		return e.root.MkdirAll(local, 0700)
	}
	if err = e.root.MkdirAll(filepath.Dir(local), 0700); err != nil {
		return err
	}
	perm := fs.FileMode(0600)
	if mode.Perm()&0111 != 0 {
		perm = 0700
	}
	out, err := e.root.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(input, size+1))
	if err = errors.Join(err, out.Close()); err != nil || n != size {
		return ErrArchive
	}
	e.remaining.Expanded -= n
	return nil
}

// Extract validates every output entry inside a private staging directory.
// An optional projection can omit or rename distribution members. It cannot
// change member types, permit links or disable output bounds.
func Extract(ctx context.Context, dir, path string, file *os.File, size int64, limits Limits, project func(string, fs.FileMode) string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	e := extraction{root, map[string]bool{}, limits}
	switch {
	case strings.HasSuffix(path, ".zip"):
		z, err := zip.NewReader(file, size)
		if err != nil || len(z.File) == 0 {
			return ErrArchive
		}
		if len(z.File) > limits.Files {
			return ErrLimit
		}
		for _, item := range z.File {
			if err = ctx.Err(); err != nil {
				return err
			}
			name := item.Name
			if project != nil {
				name = project(name, item.Mode())
				if name == "" {
					continue
				}
			}
			rd, err := item.Open()
			if err != nil {
				return ErrArchive
			}
			err = e.entry(name, item.Mode(), int64(item.UncompressedSize64), rd)
			rd.Close()
			if err != nil {
				return err
			}
		}
	case strings.HasSuffix(path, ".tar.gz"):
		gz, err := gzip.NewReader(file)
		if err != nil {
			return ErrArchive
		}
		defer gz.Close()
		// Bound metadata and padding as well as extracted file sizes.
		stream := &io.LimitedReader{R: gz, N: limits.Expanded + int64(limits.Files)*4096 + 1<<20}
		tr := tar.NewReader(stream)
		entries := 0
		for {
			if err = ctx.Err(); err != nil {
				return err
			}
			header, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return ErrArchive
			}
			entries++
			if entries > limits.Files {
				return ErrLimit
			}
			name := header.Name
			if project != nil {
				name = project(name, header.FileInfo().Mode())
				if name == "" {
					continue
				}
			}
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
				return ErrArchive
			}
			if err = e.entry(name, header.FileInfo().Mode(), header.Size, tr); err != nil {
				return err
			}
		}
		if _, err = io.Copy(io.Discard, stream); err != nil || stream.N <= 0 || len(e.seen) == 0 {
			return ErrArchive
		}
	default:
		return ErrArchive
	}
	return nil
}
