package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/capacity"
)

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() < b.max {
		remain := b.max - b.buf.Len()
		if len(p) > remain {
			p = p[:remain]
		}
		b.buf.Write(p)
	}
	return len(p), nil
}

// Download fetches and verifies one artifact into the private update staging
// directory. The file is never executed before signature, size and digest
// verification succeed.
func Download(ctx context.Context, metadataURL string, artifact Artifact, transport http.RoundTripper, dataDir string) (string, error) {
	name := "launcher-" + artifact.SHA256[:min(16, len(artifact.SHA256))]
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return downloadArtifact(ctx, metadataURL, artifact, transport, dataDir, name, runtime.GOOS != "windows")
}

// DownloadDesktop fetches and verifies a desktop installer artifact (.exe or .dmg)
// into the private update staging directory.
func DownloadDesktop(ctx context.Context, metadataURL string, artifact Artifact, transport http.RoundTripper, dataDir string) (string, error) {
	var ext string
	switch artifact.OS {
	case "windowsdesktop":
		ext = ".exe"
	case "darwindesktop":
		ext = ".dmg"
	default:
		return "", ErrArtifact
	}
	if !digestPattern.MatchString(artifact.SHA256) || artifact.Size < 1 || artifact.Size > 256<<20 {
		return "", ErrMetadata
	}
	name := "desktop-" + artifact.SHA256[:16] + ext
	return downloadArtifact(ctx, metadataURL, artifact, transport, dataDir, name, false)
}

func downloadArtifact(ctx context.Context, metadataURL string, artifact Artifact, transport http.RoundTripper, dataDir, finalName string, executable bool) (string, error) {
	u, err := ArtifactURL(metadataURL, artifact)
	if err != nil {
		return "", err
	}
	if !digestPattern.MatchString(artifact.SHA256) || artifact.Size < 1 || artifact.Size > 256<<20 {
		return "", ErrMetadata
	}
	if err = ensurePrivateDir(Dir(dataDir)); err != nil {
		return "", err
	}
	stagedDir := StagedDir(dataDir)
	if err = ensurePrivateDir(stagedDir); err != nil {
		return "", err
	}
	if !capacity.Available(stagedDir, artifact.Size) {
		return "", errors.New("insufficient free space for launcher update")
	}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Minute, CheckRedirect: redirectPolicy(metadataURL)}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return "", ErrURL
	}
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirect) {
			return "", ErrRedirect
		}
		return "", ErrConnect
	}
	defer res.Body.Close()
	if res.StatusCode/100 == 3 {
		return "", ErrRedirect
	}
	if res.StatusCode != 200 {
		return "", ErrConnect
	}
	f, err := os.CreateTemp(stagedDir, ".download-")
	if err != nil {
		return "", err
	}
	temp := f.Name()
	defer os.Remove(temp)
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(res.Body, artifact.Size+1))
	closeErr := errors.Join(f.Sync(), f.Close())
	if err != nil || closeErr != nil {
		return "", errors.Join(ErrConnect, err, closeErr)
	}
	if n != artifact.Size || hex.EncodeToString(hash.Sum(nil)) != artifact.SHA256 {
		return "", ErrIntegrity
	}
	if runtime.GOOS != "windows" {
		mode := os.FileMode(0600)
		if executable {
			mode = 0700
		}
		if err = os.Chmod(temp, mode); err != nil {
			return "", err
		}
	}
	final := filepath.Join(stagedDir, finalName)
	if err = replaceFile(temp, final); err != nil {
		return "", err
	}
	return final, nil
}

func VerifyFile(path string, size int64, sha string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != size || info.Size() < 1 || info.Size() > 256<<20 || !digestPattern.MatchString(sha) {
		return ErrIntegrity
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, size+1))
	if err != nil || n != size || hex.EncodeToString(hash.Sum(nil)) != sha {
		return ErrIntegrity
	}
	return nil
}

// If an atomic swap was denied, the old image can still be in place.
// Verify its contents before restarting without writing to the locked path.
func matchesBackup(executable, backup string) bool {
	f, err := os.Open(backup)
	if err != nil {
		return false
	}
	defer f.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, (256<<20)+1))
	return err == nil && VerifyFile(executable, n, hex.EncodeToString(hash.Sum(nil))) == nil
}

// PrepareBackup copies the current executable into the private update
// directory before replacement begins.
func PrepareBackup(executable, dataDir string) (string, error) {
	info, err := os.Lstat(executable)
	if err != nil || !info.Mode().IsRegular() {
		return "", ErrMetadata
	}
	dir := filepath.Join(Dir(dataDir), "previous")
	if err = ensurePrivateDir(Dir(dataDir)); err != nil {
		return "", err
	}
	if err = ensurePrivateDir(dir); err != nil {
		return "", err
	}
	src, err := os.Open(executable)
	if err != nil {
		return "", err
	}
	defer src.Close()
	dst, err := os.CreateTemp(dir, ".backup-")
	if err != nil {
		return "", err
	}
	temp := dst.Name()
	defer os.Remove(temp)
	_, err = io.Copy(dst, src)
	if err = errors.Join(err, dst.Sync(), dst.Close()); err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" {
		if err = os.Chmod(temp, 0700); err != nil {
			return "", err
		}
	}
	backup := BackupPath(dataDir, executable)
	if err = replaceFile(temp, backup); err != nil {
		return "", err
	}
	return backup, nil
}

func selfCheckEnv() []string {
	var env []string
	for _, name := range []string{"PATH", "SystemRoot", "WINDIR"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}

// SelfCheck runs the staged executable's version command with a short timeout
// and checks its reported identity before the running binary is replaced.
func SelfCheck(ctx context.Context, staged, version string) error {
	job, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(job, staged, "version")
	hideWindow(cmd)
	cmd.Env = selfCheckEnv()
	out := &limitedBuffer{max: 4096}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil || job.Err() != nil {
		return ErrSelfCheck
	}
	text := strings.TrimSpace(out.buf.String())
	if !strings.HasPrefix(text, "neosco-launcher ") {
		return ErrSelfCheck
	}
	reported := strings.TrimSpace(strings.TrimPrefix(text, "neosco-launcher "))
	if !VersionMatches(reported, version) {
		return ErrSelfCheck
	}
	return nil
}

func CopyFileSync(source, target string, mode os.FileMode) error {
	src, err := os.Open(source)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ErrMetadata
	}
	dst, err := os.CreateTemp(filepath.Dir(target), ".copy-")
	if err != nil {
		return err
	}
	temp := dst.Name()
	defer os.Remove(temp)
	_, err = io.Copy(dst, src)
	if err = errors.Join(err, dst.Sync(), dst.Close()); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err = os.Chmod(temp, mode); err != nil {
			return err
		}
	}
	if err = replaceFile(temp, target); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if dir, err := os.Open(filepath.Dir(target)); err == nil {
			err = errors.Join(dir.Sync(), dir.Close())
			if err != nil {
				return err
			}
		}
	}
	return nil
}
