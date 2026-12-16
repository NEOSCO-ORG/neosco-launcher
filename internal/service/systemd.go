//go:build linux

package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var (
	systemdRoot = "/"
	systemdExec = func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, args...).CombinedOutput()
	}
)

const systemdUnit = Name + ".service"

func systemdPath() string {
	return filepath.Join(systemdRoot, "etc", "systemd", "system", systemdUnit)
}

func systemdRequireRoot() error {
	if systemdRoot == "/" && os.Geteuid() != 0 {
		return errors.New("installing or controlling a system service requires administrator privileges")
	}
	return nil
}

func systemdArg(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range value {
		switch r {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '%':
			b.WriteString("%%")
		case '$':
			b.WriteString("$$")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func renderSystemdUnit(o Options) string {
	return fmt.Sprintf(`[Unit]
Description=Neosco Launcher
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s serve --data-dir %s
Environment=NEOSCO_SERVICE_MANAGER=systemd
Restart=on-failure
RestartSec=2
# Detached application process groups must survive service restarts.
KillMode=process
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
`, systemdArg(o.Executable), systemdArg(o.DataDir))
}

func systemdRun(args ...string) error {
	out, err := systemdExec("systemctl", args...)
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, detail)
		}
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func writeUnit(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".neosco-launcher-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.WriteString(content); err != nil {
		f.Close()
		return err
	}
	if err = f.Chmod(0644); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func Install(opts Options) (Status, error) {
	o, err := Validate(opts)
	if err != nil {
		return Status{Manager: "systemd", Name: Name}, err
	}
	if err = systemdRequireRoot(); err != nil {
		return Status{Manager: "systemd", Name: Name}, err
	}
	path := systemdPath()
	if _, err = os.Stat(path); err == nil {
		return Status{Manager: "systemd", Name: Name, Installed: true, Path: path}, ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return Status{Manager: "systemd", Name: Name}, err
	}
	if err = writeUnit(path, renderSystemdUnit(o)); err != nil {
		return Status{Manager: "systemd", Name: Name}, err
	}
	cleanup := func() {
		_ = os.Remove(path)
		_, _ = systemdExec("systemctl", "daemon-reload")
	}
	if err = systemdRun("daemon-reload"); err != nil {
		cleanup()
		return Status{Manager: "systemd", Name: Name}, err
	}
	if err = systemdRun("enable", "--now", systemdUnit); err != nil {
		_, _ = systemdExec("systemctl", "disable", "--now", systemdUnit)
		cleanup()
		return Status{Manager: "systemd", Name: Name}, err
	}
	st := Status{Manager: "systemd", Name: Name, Installed: true, Running: true, Path: path, Detail: "enabled and started"}
	return st, nil
}

func Uninstall() error {
	if err := systemdRequireRoot(); err != nil {
		return err
	}
	path := systemdPath()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return ErrNotInstalled
	} else if err != nil {
		return err
	}
	if err := systemdRun("disable", "--now", systemdUnit); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return systemdRun("daemon-reload")
}

func Query() (Status, error) {
	path := systemdPath()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return Status{Manager: "systemd", Name: Name, Path: path}, nil
	} else if err != nil {
		return Status{Manager: "systemd", Name: Name}, err
	}
	out, err := systemdExec("systemctl", "is-active", systemdUnit)
	state := strings.TrimSpace(string(out))
	st := Status{Manager: "systemd", Name: Name, Installed: true, Running: state == "active", Path: path, Detail: state}
	if err != nil && state == "" {
		st.Detail = "systemctl status unavailable"
	}
	return st, nil
}

func Start() error {
	if err := systemdRequireRoot(); err != nil {
		return err
	}
	if _, err := os.Stat(systemdPath()); errors.Is(err, os.ErrNotExist) {
		return ErrNotInstalled
	} else if err != nil {
		return err
	}
	return systemdRun("start", systemdUnit)
}

func Stop() error {
	if err := systemdRequireRoot(); err != nil {
		return err
	}
	if _, err := os.Stat(systemdPath()); errors.Is(err, os.ErrNotExist) {
		return ErrNotInstalled
	} else if err != nil {
		return err
	}
	return systemdRun("stop", systemdUnit)
}

func Restart() error { return restartSystemd(false) }

// RestartRestored runs only after the update helper restores the old launcher.
// A failed candidate can exhaust the unit's start budget before rollback.
func RestartRestored() error { return restartSystemd(true) }

func restartSystemd(restored bool) error {
	if err := systemdRequireRoot(); err != nil {
		return err
	}
	if _, err := os.Stat(systemdPath()); errors.Is(err, os.ErrNotExist) {
		return ErrNotInstalled
	} else if err != nil {
		return err
	}
	err := systemdRun("restart", systemdUnit)
	if err == nil || !restored {
		return err
	}
	result, queryErr := systemdExec("systemctl", "show", "--property=Result", "--value", systemdUnit)
	if queryErr != nil || strings.TrimSpace(string(result)) != "start-limit-hit" {
		return err
	}
	// Retry the restored executable once. Do not change the unit's limits or
	// reset any other service. The caller still verifies the running version.
	if resetErr := systemdRun("reset-failed", systemdUnit); resetErr != nil {
		return errors.Join(err, resetErr)
	}
	if retryErr := systemdRun("start", systemdUnit); retryErr != nil {
		return errors.Join(err, retryErr)
	}
	return nil
}

func PlatformManager() string { return "systemd" }
