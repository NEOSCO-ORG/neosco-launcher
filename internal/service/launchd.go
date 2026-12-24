//go:build darwin

package service

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	launchdRoot = "/"
	launchdExec = func(name string, args ...string) ([]byte, error) {
		return exec.Command(name, args...).CombinedOutput()
	}
)

func launchdPath() string {
	return filepath.Join(launchdRoot, "Library", "LaunchDaemons", LaunchdLabel+".plist")
}

func launchdRequireRoot() error {
	if launchdRoot == "/" && os.Geteuid() != 0 {
		return errors.New("installing or controlling a system service requires administrator privileges")
	}
	return nil
}

func xmlText(value string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(value))
	return b.String()
}

var launchdUserLookup = func(uid uint32) (string, error) {
	out, err := exec.Command("/usr/bin/id", "-nu", strconv.FormatUint(uint64(uid), 10)).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func launchdDataDirUser(dir string) string {
	info, err := os.Stat(dir)
	if err != nil {
		return ""
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return ""
	}
	name, err := launchdUserLookup(st.Uid)
	if err != nil || name == "" || name == "root" || strings.ContainsAny(name, "\x00\r\n") {
		return ""
	}
	return name
}

func renderLaunchdPlist(o Options, userName string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + xmlText(LaunchdLabel) + `</string>
  <key>ProgramArguments</key>
  <array>
    <string>` + xmlText(o.Executable) + `</string>
    <string>serve</string>
    <string>--data-dir</string>
    <string>` + xmlText(o.DataDir) + `</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>NEOSCO_SERVICE_MANAGER</key><string>launchd</string>
  </dict>
`)
	if userName != "" {
		b.WriteString(`  <key>UserName</key><string>` + xmlText(userName) + `</string>
`)
	}
	b.WriteString(`  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict><key>SuccessfulExit</key><false/></dict>
  <key>AbandonProcessGroup</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>ThrottleInterval</key><integer>2</integer>
</dict>
</plist>
`)
	return b.String()
}

func launchdRun(args ...string) error {
	out, err := launchdExec("launchctl", args...)
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("launchctl %s: %w: %s", strings.Join(args, " "), err, detail)
		}
		return fmt.Errorf("launchctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func writePlist(path, content string) error {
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
		return Status{Manager: "launchd", Name: Name}, err
	}
	if err = launchdRequireRoot(); err != nil {
		return Status{Manager: "launchd", Name: Name}, err
	}
	path := launchdPath()
	if _, err = os.Stat(path); err == nil {
		return Status{Manager: "launchd", Name: Name, Installed: true, Path: path}, ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return Status{Manager: "launchd", Name: Name}, err
	}
	if err = writePlist(path, renderLaunchdPlist(o, launchdDataDirUser(o.DataDir))); err != nil {
		return Status{Manager: "launchd", Name: Name}, err
	}
	if err = launchdRun("bootstrap", "system", path); err != nil {
		_ = os.Remove(path)
		return Status{Manager: "launchd", Name: Name}, err
	}
	if err = launchdRun("enable", "system/"+LaunchdLabel); err != nil {
		_, _ = launchdExec("launchctl", "bootout", "system/"+LaunchdLabel)
		_ = os.Remove(path)
		return Status{Manager: "launchd", Name: Name}, err
	}
	return Status{Manager: "launchd", Name: Name, Installed: true, Running: true, Path: path, Detail: "loaded and started"}, nil
}

func Uninstall() error {
	if err := launchdRequireRoot(); err != nil {
		return err
	}
	path := launchdPath()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return ErrNotInstalled
	} else if err != nil {
		return err
	}
	if out, err := launchdExec("launchctl", "bootout", "system/"+LaunchdLabel); err != nil {
		detail := strings.ToLower(string(out))
		if !strings.Contains(detail, "not loaded") && !strings.Contains(detail, "no such process") && !strings.Contains(detail, "could not find") {
			return fmt.Errorf("launchctl bootout: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func Query() (Status, error) {
	path := launchdPath()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return Status{Manager: "launchd", Name: Name, Path: path}, nil
	} else if err != nil {
		return Status{Manager: "launchd", Name: Name}, err
	}
	out, err := launchdExec("launchctl", "print", "system/"+LaunchdLabel)
	detail := ""
	if err == nil {
		detail = "loaded"
	}
	return Status{
		Manager: "launchd", Name: Name, Installed: true, Path: path,
		Running: err == nil && strings.Contains(string(out), "state = running"),
		Detail:  detail,
	}, nil
}

func Start() error {
	if err := launchdRequireRoot(); err != nil {
		return err
	}
	if _, err := os.Stat(launchdPath()); errors.Is(err, os.ErrNotExist) {
		return ErrNotInstalled
	} else if err != nil {
		return err
	}
	return launchdRun("kickstart", "system/"+LaunchdLabel)
}

func launchdNotRunning(out []byte) bool {
	detail := strings.ToLower(string(out))
	return strings.Contains(detail, "not loaded") ||
		strings.Contains(detail, "no such process") ||
		strings.Contains(detail, "could not find") ||
		strings.Contains(detail, "not running")
}

func waitLaunchdStopped(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		out, err := launchdExec("launchctl", "print", "system/"+LaunchdLabel)
		if err != nil || !strings.Contains(string(out), "state = running") {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func Stop() error {
	if err := launchdRequireRoot(); err != nil {
		return err
	}
	if _, err := os.Stat(launchdPath()); errors.Is(err, os.ErrNotExist) {
		return ErrNotInstalled
	} else if err != nil {
		return err
	}
	if out, err := launchdExec("launchctl", "kill", "SIGTERM", "system/"+LaunchdLabel); err != nil {
		if launchdNotRunning(out) {
			return nil
		}
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("launchctl kill SIGTERM system/%s: %w: %s", LaunchdLabel, err, detail)
		}
		return fmt.Errorf("launchctl kill SIGTERM system/%s: %w", LaunchdLabel, err)
	}
	if waitLaunchdStopped(15 * time.Second) {
		return nil
	}
	// Escalate only after the graceful window expires.
	if out, err := launchdExec("launchctl", "kill", "SIGKILL", "system/"+LaunchdLabel); err != nil && !launchdNotRunning(out) {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("launchctl kill SIGKILL system/%s: %w: %s", LaunchdLabel, err, detail)
		}
		return fmt.Errorf("launchctl kill SIGKILL system/%s: %w", LaunchdLabel, err)
	}
	if !waitLaunchdStopped(5 * time.Second) {
		return errors.New("timed out waiting for launchd service to stop")
	}
	return nil
}

func Restart() error {
	if err := launchdRequireRoot(); err != nil {
		return err
	}
	if _, err := os.Stat(launchdPath()); errors.Is(err, os.ErrNotExist) {
		return ErrNotInstalled
	} else if err != nil {
		return err
	}
	if err := Stop(); err != nil {
		return launchdRun("kickstart", "-k", "system/"+LaunchdLabel)
	}
	return launchdRun("kickstart", "system/"+LaunchdLabel)
}

func PlatformManager() string { return "launchd" }
