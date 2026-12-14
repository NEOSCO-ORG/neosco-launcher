// Package service installs and controls the single native host service that
// manages every launcher application.
package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const (
	Name         = "neosco-launcher"
	LaunchdLabel = "com.neosco.launcher"
)

var (
	ErrUnsupported  = errors.New("native host service is not supported on this operating system")
	ErrExists       = errors.New("neosco-launcher service is already installed; uninstall it first")
	ErrNotInstalled = errors.New("neosco-launcher service is not installed")
)

type Options struct {
	Executable string
	DataDir    string
}

type Status struct {
	Manager   string `json:"manager"`
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Path      string `json:"path,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

func Validate(o Options) (Options, error) {
	for _, value := range []string{o.Executable, o.DataDir} {
		if value == "" || !filepath.IsAbs(value) || strings.ContainsAny(value, "\x00\r\n") {
			return o, errors.New("choose absolute executable and data directory paths without control characters")
		}
	}
	o.Executable = filepath.Clean(o.Executable)
	o.DataDir = filepath.Clean(o.DataDir)
	if o.Executable == string(filepath.Separator) || o.DataDir == string(filepath.Separator) {
		return o, errors.New("choose a file path for the executable and a dedicated data directory")
	}
	return o, nil
}

// DetectManager reports the active service manager from the managed unit.
// It is empty in user mode.
func DetectManager() string {
	switch strings.TrimSpace(os.Getenv("NEOSCO_SERVICE_MANAGER")) {
	case "systemd":
		return "systemd"
	case "launchd":
		return "launchd"
	case "windows":
		return "windows"
	default:
		return ""
	}
}

func SupportedManager(manager string) bool {
	switch manager {
	case "systemd", "launchd", "windows":
		return true
	default:
		return false
	}
}

func Mode(manager string) string {
	if SupportedManager(manager) {
		return "service"
	}
	return "user"
}
