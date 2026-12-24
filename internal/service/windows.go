//go:build windows

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func windowsWrap(err error) error {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("administrator privileges are required to manage the Windows service: %w", err)
	}
	return err
}

func waitWindowsState(s *mgr.Service, want svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if st.State == svc.Stopped && want != svc.Stopped {
			return fmt.Errorf("service stopped while waiting for %s", stateName(want))
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("timed out waiting for service state %s", stateName(want))
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func stateName(state svc.State) string {
	switch state {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start pending"
	case svc.StopPending:
		return "stop pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue pending"
	case svc.PausePending:
		return "pause pending"
	case svc.Paused:
		return "paused"
	default:
		return fmt.Sprintf("state %d", state)
	}
}

func Install(opts Options) (Status, error) {
	o, err := Validate(opts)
	if err != nil {
		return Status{Manager: "windows", Name: Name}, err
	}
	m, err := mgr.Connect()
	if err != nil {
		return Status{Manager: "windows", Name: Name}, windowsWrap(err)
	}
	defer m.Disconnect()
	existing, err := m.OpenService(Name)
	if err == nil {
		existing.Close()
		return Status{Manager: "windows", Name: Name, Installed: true}, ErrExists
	}
	if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return Status{Manager: "windows", Name: Name}, windowsWrap(err)
	}
	s, err := m.CreateService(Name, o.Executable, mgr.Config{
		DisplayName: "Neosco Launcher",
		Description: "Neosco Launcher host service managing local applications.",
		StartType:   mgr.StartAutomatic,
	}, "service", "run", "--data-dir", o.DataDir)
	if err != nil {
		return Status{Manager: "windows", Name: Name}, windowsWrap(err)
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
	}, 86400)
	if err = s.Start(); err != nil {
		_ = s.Delete()
		return Status{Manager: "windows", Name: Name}, windowsWrap(err)
	}
	if err = waitWindowsState(s, svc.Running, 15*time.Second); err != nil {
		_, _ = s.Control(svc.Stop)
		_ = waitWindowsState(s, svc.Stopped, 15*time.Second)
		_ = s.Delete()
		return Status{Manager: "windows", Name: Name}, err
	}
	return Status{Manager: "windows", Name: Name, Installed: true, Running: true, Detail: "automatic start"}, nil
}

func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return windowsWrap(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ErrNotInstalled
	}
	if err != nil {
		return windowsWrap(err)
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return windowsWrap(err)
	}
	if st.State != svc.Stopped {
		if _, err = s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return windowsWrap(err)
		}
		if err = waitWindowsState(s, svc.Stopped, 20*time.Second); err != nil {
			return err
		}
	}
	if err = s.Delete(); err != nil {
		return windowsWrap(err)
	}
	return nil
}

func Query() (Status, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return Status{Manager: "windows", Name: Name}, windowsWrap(err)
	}
	m := &mgr.Mgr{Handle: h}
	defer m.Disconnect()
	namePtr, err := windows.UTF16PtrFromString(Name)
	if err != nil {
		return Status{Manager: "windows", Name: Name}, err
	}
	sh, err := windows.OpenService(m.Handle, namePtr, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return Status{Manager: "windows", Name: Name}, nil
	}
	if err != nil {
		return Status{Manager: "windows", Name: Name}, windowsWrap(err)
	}
	s := &mgr.Service{Name: Name, Handle: sh}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return Status{Manager: "windows", Name: Name, Installed: true}, windowsWrap(err)
	}
	return Status{Manager: "windows", Name: Name, Installed: true, Running: st.State == svc.Running, Detail: stateName(st.State)}, nil
}

func Start() error {
	m, err := mgr.Connect()
	if err != nil {
		return windowsWrap(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ErrNotInstalled
	}
	if err != nil {
		return windowsWrap(err)
	}
	defer s.Close()
	if err = s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return windowsWrap(err)
	}
	return waitWindowsState(s, svc.Running, 15*time.Second)
}

func Stop() error {
	m, err := mgr.Connect()
	if err != nil {
		return windowsWrap(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ErrNotInstalled
	}
	if err != nil {
		return windowsWrap(err)
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return windowsWrap(err)
	}
	if st.State == svc.Stopped {
		return nil
	}
	if _, err = s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return windowsWrap(err)
	}
	return waitWindowsState(s, svc.Stopped, 20*time.Second)
}

func Restart() error {
	m, err := mgr.Connect()
	if err != nil {
		return windowsWrap(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ErrNotInstalled
	}
	if err != nil {
		return windowsWrap(err)
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return windowsWrap(err)
	}
	if st.State != svc.Stopped {
		if _, err = s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return windowsWrap(err)
		}
		if err = waitWindowsState(s, svc.Stopped, 20*time.Second); err != nil {
			return err
		}
	}
	if err = s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return windowsWrap(err)
	}
	return waitWindowsState(s, svc.Running, 15*time.Second)
}

type windowsHandler struct {
	run func(context.Context) error
}

func (h *windowsHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				return false, 1
			}
			return false, 0
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}

// Run connects the current process to the Windows Service Control Manager.
func Run(name string, run func(context.Context) error) error {
	if err := os.Setenv("NEOSCO_SERVICE_MANAGER", "windows"); err != nil {
		return err
	}
	return svc.Run(name, &windowsHandler{run: run})
}

func PlatformManager() string { return "windows" }
