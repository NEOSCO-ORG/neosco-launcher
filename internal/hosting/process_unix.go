//go:build !windows

package hosting

import (
	"os/exec"
	"syscall"
)

func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
func stopGroup(pid int, force bool) error {
	group, err := syscall.Getpgid(pid)
	if err != nil || group != pid {
		return ErrIdentity
	}
	signal := syscall.SIGTERM
	if force {
		signal = syscall.SIGKILL
	}
	return syscall.Kill(-group, signal)
}
