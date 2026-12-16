package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/service"
	ps "github.com/shirou/gopsutil/v4/process"
	"golang.org/x/mod/semver"
)

const DefaultWatchdogSeconds = 20

type Running interface {
	Exited() bool
	Stop() error
}

type System interface {
	RequestShutdown(plan Plan) error
	WaitParentExit(pid int, timeout time.Duration) error
	Replace(executable, source string, mode os.FileMode) error
	Start(executable, dataDir string) (Running, error)
	Ready(runtimePath, adminURL, version string, timeout time.Duration, running Running) error
	StopService(kind string) error
	RestartService(kind string, restored bool) error
}

type DefaultSystem struct{}

func (DefaultSystem) RequestShutdown(plan Plan) error {
	base, token, err := ReadRuntimeToken(plan.RuntimePath)
	if err != nil {
		return fmt.Errorf("read running launcher credential: %w", err)
	}
	u, err := url.Parse(base)
	if err != nil {
		return ErrURL
	}
	target := *u
	target.Path = strings.TrimRight(u.Path, "/") + "/api/v1/update-shutdown"
	req, err := http.NewRequest("POST", target.String(), strings.NewReader("{}"))
	if err != nil {
		return err
	}
	req.Header.Set("Origin", "http://"+u.Host)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Neosco-Local-Token", token)
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("ask running launcher to restart: %w", err)
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode != http.StatusAccepted && res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("launcher rejected restart request with status %d", res.StatusCode)
	}
	return nil
}

func (DefaultSystem) WaitParentExit(pid int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		exists, err := ps.PidExists(int32(pid))
		if err != nil {
			return fmt.Errorf("check launcher process %d: %w", pid, err)
		}
		if !exists {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("launcher process %d did not exit", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (DefaultSystem) Replace(executable, source string, mode os.FileMode) error {
	return CopyFileSync(source, executable, mode)
}

type startedProcess struct {
	cmd  *exec.Cmd
	done chan error
}

func (p *startedProcess) Exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}
func (p *startedProcess) Stop() error {
	if p.Exited() {
		return nil
	}
	if err := p.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	select {
	case <-p.done:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("new launcher did not stop")
	}
}

func (DefaultSystem) Start(executable, dataDir string) (Running, error) {
	if err := ensurePrivateDir(filepath.Join(dataDir, "logs")); err != nil {
		return nil, err
	}
	log, err := os.OpenFile(filepath.Join(dataDir, "logs", "launcher-update.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(executable, "serve", "--data-dir", dataDir)
	cmd.Env = os.Environ()
	cmd.Stdout = log
	cmd.Stderr = log
	cmd.Stdin = nil
	detachProcess(cmd)
	if err = cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	log.Close()
	p := &startedProcess{cmd: cmd, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	return p, nil
}

func (DefaultSystem) Ready(runtimePath, adminURL, version string, timeout time.Duration, running Running) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		if running != nil && running.Exited() {
			return errors.New("launcher exited before readiness")
		}
		base := adminURL
		if runtimeURL, _, err := ReadRuntimeToken(runtimePath); err == nil && runtimeURL != "" {
			base = runtimeURL
		}
		if target, err := url.Parse(base); err == nil {
			ready := *target
			ready.Path = strings.TrimRight(target.Path, "/") + "/readyz"
			res, err := client.Get(ready.String())
			if err == nil {
				var body struct {
					Status  string `json:"status"`
					Version string `json:"version"`
				}
				decodeErr := json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&body)
				res.Body.Close()
				if res.StatusCode == 200 && decodeErr == nil && body.Status == "ready" && VersionMatches(body.Version, version) {
					return nil
				}
			}
		}
		if !time.Now().Before(deadline) {
			return errors.New("launcher readiness timed out")
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// ValidServiceManager reports the host service managers that can own and
// restart a managed launcher installation.
func ValidServiceManager(kind string) bool { return service.SupportedManager(kind) }

func (DefaultSystem) StopService(kind string) error {
	if !service.SupportedManager(kind) || kind != service.PlatformManager() {
		return ErrMetadata
	}
	return service.Stop()
}

func (DefaultSystem) RestartService(kind string, restored bool) error {
	if !service.SupportedManager(kind) {
		return fmt.Errorf("unsupported service manager %q", kind)
	}
	if kind != service.PlatformManager() {
		return fmt.Errorf("service manager %q does not match this platform", kind)
	}
	if restored {
		return service.RestartRestored()
	}
	return service.Restart()
}

func (p Plan) validate() (Plan, error) {
	if p.WatchdogSeconds == 0 {
		p.WatchdogSeconds = DefaultWatchdogSeconds
	}
	if p.ParentPID <= 0 || !filepath.IsAbs(p.Executable) || !filepath.IsAbs(p.DataDir) || p.Version == "" || strings.HasPrefix(p.Version, "v") || !semver.IsValid("v"+p.Version) || !digestPattern.MatchString(p.SHA256) || p.Size < 1 || p.Size > 256<<20 || p.Version == p.PreviousVersion || p.AdminURL == "" || p.RuntimePath == "" || p.WatchdogSeconds < 1 || p.WatchdogSeconds > 120 || p.ServiceManager != "" && !ValidServiceManager(p.ServiceManager) {
		return p, ErrMetadata
	}
	updatesDir, err := filepath.Abs(Dir(p.DataDir))
	if err != nil {
		return p, ErrMetadata
	}
	confined := func(name string) bool {
		abs, err := filepath.Abs(name)
		if err != nil {
			return false
		}
		rel, err := filepath.Rel(updatesDir, abs)
		return err == nil && rel != "." && filepath.IsLocal(rel)
	}
	if !confined(p.Staged) || !confined(p.Backup) || !confined(p.LogPath) {
		return p, ErrMetadata
	}
	if abs, err := filepath.Abs(p.RuntimePath); err != nil || abs != filepath.Join(p.DataDir, "runtime.json") {
		return p, ErrMetadata
	}
	return p, nil
}

// ApplyPlan performs the staged swap and readiness watchdog from a detached
// helper process. It records every outcome in the private status file.
func ApplyPlan(plan Plan, sys System) error {
	plan, err := plan.validate()
	if err != nil {
		return err
	}
	statusPath := StatusPath(plan.DataDir)
	status := Status{
		State:           "restarting",
		CurrentVersion:  plan.PreviousVersion,
		TargetVersion:   plan.Version,
		TargetSHA256:    plan.SHA256,
		PreviousVersion: plan.PreviousVersion,
		Message:         "Preparing launcher update.",
		UpdatedAt:       time.Now().Unix(),
	}
	writeStatus := func() error { return SaveStatus(statusPath, status) }
	if err := writeStatus(); err != nil {
		return err
	}
	failBeforeShutdown := func(err error) error {
		status.State = "failed"
		status.Message = err.Error()
		status.UpdatedAt = time.Now().Unix()
		_ = writeStatus()
		return err
	}
	if err := VerifyFile(plan.Staged, plan.Size, plan.SHA256); err != nil {
		return failBeforeShutdown(fmt.Errorf("staged launcher verification failed: %w", err))
	}
	if info, err := os.Lstat(plan.Backup); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return failBeforeShutdown(errors.New("previous launcher backup is missing"))
	}
	if err := sys.RequestShutdown(plan); err != nil {
		return failBeforeShutdown(err)
	}
	if err := sys.WaitParentExit(plan.ParentPID, 15*time.Second); err != nil {
		return failBeforeShutdown(err)
	}
	timeout := time.Duration(plan.WatchdogSeconds) * time.Second
	start := func(version string, restored bool) (Running, error) {
		var running Running
		var err error
		if plan.ServiceManager != "" {
			err = sys.RestartService(plan.ServiceManager, restored)
		} else {
			running, err = sys.Start(plan.Executable, plan.DataDir)
		}
		if err != nil {
			return nil, fmt.Errorf("start launcher: %w", err)
		}
		if err = sys.Ready(plan.RuntimePath, plan.AdminURL, version, timeout, running); err != nil {
			return running, fmt.Errorf("launcher readiness failed: %w", err)
		}
		return running, nil
	}
	snapshot, err := saveSnapshot(plan.DataDir)
	if err != nil {
		_, restartErr := start(plan.PreviousVersion, false)
		return failBeforeShutdown(errors.Join(fmt.Errorf("save pre-update state: %w", err), restartErr))
	}
	status.Message = "Installing staged launcher."
	status.UpdatedAt = time.Now().Unix()
	_ = writeStatus()
	var running Running
	installed := false
	if err = sys.Replace(plan.Executable, plan.Staged, 0755); err == nil {
		installed = true
		running, err = start(plan.Version, false)
	} else {
		err = fmt.Errorf("install staged launcher: %w", err)
	}
	if err != nil {
		reason := err
		rollback := func() error {
			if installed {
				if plan.ServiceManager != "" {
					if err := sys.StopService(plan.ServiceManager); err != nil {
						return fmt.Errorf("stop candidate service: %w", err)
					}
				} else if running != nil {
					if err := running.Stop(); err != nil {
						return fmt.Errorf("stop candidate: %w", err)
					}
				}
				if err := snapshotState(plan.DataDir, snapshot, true); err != nil {
					return fmt.Errorf("restore pre-update state: %w", err)
				}
			}
			if installed || !matchesBackup(plan.Executable, plan.Backup) {
				if err := sys.Replace(plan.Executable, plan.Backup, 0755); err != nil {
					return err
				}
			}
			_, err := start(plan.PreviousVersion, true)
			return err
		}
		if rollbackErr := rollback(); rollbackErr != nil {
			return failBeforeShutdown(errors.Join(reason, fmt.Errorf("rollback failed (snapshot %s): %w", filepath.Base(snapshot), rollbackErr)))
		}
		_ = os.Remove(snapshot)
		status.State = "rolled-back"
		status.Message = reason.Error()
		status.UpdatedAt = time.Now().Unix()
		return errors.Join(reason, writeStatus())
	}
	_ = os.Remove(snapshot)
	status.State = "succeeded"
	status.CurrentVersion = plan.Version
	status.Message = "Launcher updated and ready."
	status.UpdatedAt = time.Now().Unix()
	if err := writeStatus(); err != nil {
		return err
	}
	_ = os.Remove(plan.Staged)
	return nil
}

// UpdateHelper runs the detached helper command for one plan file.
func UpdateHelper(planPath string) error {
	plan, err := LoadPlan(planPath)
	if err != nil {
		return err
	}
	defer os.Remove(planPath)
	return ApplyPlan(plan, DefaultSystem{})
}

// installOwner is pinned at link time for package-manager installations.
var installOwner string

func ManagedOwner(executable string) string {
	if installOwner == "package" || installOwner == "desktop" {
		return installOwner
	}
	if os.Getenv("NEOSCO_DESKTOP_MANAGED") == "1" || os.Getenv("NEOSCO_UPDATE_OWNER") == "desktop" || strings.Contains(strings.ToLower(filepath.ToSlash(executable)), ".app/contents/") {
		return "desktop"
	}
	if os.Getenv("NEOSCO_UPDATE_OWNER") == "package" {
		return "package"
	}
	return ""
}

func DesktopManaged(executable string) bool { return ManagedOwner(executable) == "desktop" }
