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

// A leader can exit while a child still owns the group or a listening socket.
func groupGone(p state.Process) bool {
	return p.PID > 1 && syscall.Kill(-p.PID, 0) == syscall.ESRCH
}
