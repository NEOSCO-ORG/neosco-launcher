//go:build !windows

package hosting

import (
	"os"
	"os/exec"
	"syscall"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (h *Host) captureExecutable() (string, error) { return os.Executable() }

func detach(cmd *exec.Cmd)                     { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
func startGroup(cmd *exec.Cmd) (string, error) { return "", cmd.Start() }
func stopGroup(process state.Process, force bool, initial string) error {
	pid := process.PID
	group, err := syscall.Getpgid(pid)
	if err != nil || group != pid {
		return ErrIdentity
	}
	signal := syscall.SIGTERM
	if initial == "INT" {
		signal = syscall.SIGINT
	}
	if force {
		signal = syscall.SIGKILL
	}
	return syscall.Kill(-group, signal)
}

func stopLaunched(pid int, _ string) error {
	if pid <= 1 {
		return nil
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
		return syscall.Kill(pid, syscall.SIGKILL)
	}
	return nil
}

func stopOrphanGroup(p state.Process, signaled bool) error {
	if !signaled || p.PID <= 1 {
		return ErrIdentity
	}
	if err := syscall.Kill(-p.PID, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
		return err
	}
	return nil
}

// A leader can exit while a child still owns the group or a listening socket.
func groupGone(p state.Process) bool {
	return p.PID > 1 && syscall.Kill(-p.PID, 0) == syscall.ESRCH
}
