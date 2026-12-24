package update

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

type Status struct {
	State           string `json:"state"`
	CurrentVersion  string `json:"currentVersion"`
	TargetVersion   string `json:"targetVersion,omitempty"`
	TargetSHA256    string `json:"targetSHA256,omitempty"`
	PreviousVersion string `json:"previousVersion,omitempty"`
	Message         string `json:"message,omitempty"`
	UpdatedAt       int64  `json:"updatedAt"`
}

type Plan struct {
	ParentPID       int    `json:"parentPid"`
	Executable      string `json:"executable"`
	Staged          string `json:"staged"`
	Size            int64  `json:"size"`
	Backup          string `json:"backup"`
	DataDir         string `json:"dataDir"`
	Version         string `json:"version"`
	PreviousVersion string `json:"previousVersion"`
	SHA256          string `json:"sha256"`
	AdminURL        string `json:"adminUrl"`
	RuntimePath     string `json:"runtimePath"`
	LogPath         string `json:"logPath"`
	WatchdogSeconds int    `json:"watchdogSeconds,omitempty"`
	ServiceManager  string `json:"serviceManager,omitempty"`
}

func Dir(dataDir string) string        { return filepath.Join(dataDir, "updates") }
func CheckPath(dataDir string) string  { return filepath.Join(Dir(dataDir), "check.json") }
func StatusPath(dataDir string) string { return filepath.Join(Dir(dataDir), "status.json") }
func PlanPath(dataDir string) string   { return filepath.Join(Dir(dataDir), "plan.json") }
func StagedDir(dataDir string) string  { return filepath.Join(Dir(dataDir), "staged") }
func BackupPath(dataDir, executable string) string {
	return filepath.Join(Dir(dataDir), "previous", filepath.Base(executable))
}
func HelperLogPath(dataDir string) string { return filepath.Join(Dir(dataDir), "helper.log") }

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return ErrMetadata
	}
	return nil
}

func SaveFile(path string, value any) error {
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = json.NewEncoder(f).Encode(value); err == nil {
		err = errors.Join(f.Sync(), f.Close())
	} else {
		f.Close()
	}
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err = os.Chmod(name, 0600); err != nil {
			return err
		}
	}
	if err = replaceFile(name, path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if d, err := os.Open(filepath.Dir(path)); err == nil {
			err = errors.Join(d.Sync(), d.Close())
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func LoadFile(path string, value any) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return ErrMetadata
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	decoder := json.NewDecoder(io.LimitReader(f, 1<<20))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(value); err != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrMetadata
	}
	return nil
}

// Keep cache identity local. An old or unrelated record must not
// advertise a candidate or delay the next scheduled check.
type cachedCheck struct {
	CheckResult
	Scope string `json:"scope"`
}

func SaveCheck(path, scope string, result CheckResult) error {
	return SaveFile(path, cachedCheck{CheckResult: result, Scope: scope})
}
func LoadCheck(path, scope string) (CheckResult, error) {
	var record cachedCheck
	if err := LoadFile(path, &record); err != nil {
		return CheckResult{}, err
	}
	if scope == "" || record.Scope != scope {
		return CheckResult{}, os.ErrNotExist
	}
	return record.CheckResult, nil
}
func SaveStatus(path string, status Status) error { return SaveFile(path, status) }
func LoadStatus(path string) (Status, error) {
	var status Status
	err := LoadFile(path, &status)
	return status, err
}
func SavePlan(path string, plan Plan) error { return SaveFile(path, plan) }
func LoadPlan(path string) (Plan, error) {
	var plan Plan
	err := LoadFile(path, &plan)
	return plan, err
}

func ReadRuntimeToken(path string) (string, string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return "", "", ErrMetadata
	}
	f, err := os.Open(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	var rt struct {
		URL        string `json:"url"`
		LocalToken string `json:"localToken"`
	}
	if err = json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&rt); err != nil || rt.URL == "" || rt.LocalToken == "" {
		return "", "", ErrMetadata
	}
	return rt.URL, rt.LocalToken, nil
}
