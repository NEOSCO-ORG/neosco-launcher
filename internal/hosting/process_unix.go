//go:build !windows

package hosting

import (
	"os/exec"
	"syscall"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func detach(cmd *exec.Cmd)                     { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
func startGroup(cmd *exec.Cmd) (string, error) { return "", cmd.Start() }
func stopGroup(process state.Process, force bool) error {
	pid := process.PID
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
