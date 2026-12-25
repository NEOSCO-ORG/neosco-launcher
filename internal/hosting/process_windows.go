package hosting

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"golang.org/x/sys/windows"
)

// Windows locks the image of a running process. Detached log readers
// survive the launcher, so they must not hold the installed image open.
// Guarded by h.captureMu. Share one copy per engine instance.
func (h *Host) captureExecutable() (string, error) {
	h.captureMu.Lock()
	defer h.captureMu.Unlock()
	if h.captureImage != "" {
		return h.captureImage, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	src, err := os.Open(exe)
	if err != nil {
		return "", err
	}
	defer src.Close()
	dir := filepath.Join(h.db.DataDir(), "log-readers")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return "", ErrConfiguration
	}
	// A reader still handling an adopted process keeps its copy locked.
	// Remove only obsolete copies that Windows allows us to unlink.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if ok, _ := filepath.Match("capture-*.exe", entry.Name()); ok && entry.Type().IsRegular() {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
	dst, err := os.CreateTemp(dir, "capture-*.exe")
	if err != nil {
		return "", err
	}
	_, err = io.Copy(dst, src)
	if err = errors.Join(err, dst.Close()); err != nil {
		_ = os.Remove(dst.Name())
		return "", err
	}
	h.captureImage = dst.Name()
	return h.captureImage, nil
}

func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_NO_WINDOW}
}

// Keep a handle in the child so a replacement engine can reopen the job by
// name. Closing the engine's handle must not stop the application.
func startGroup(cmd *exec.Cmd) (string, error) {
	name := "Local\\Neosco-" + rand.Text()
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	job, err := windows.CreateJobObject(nil, ptr)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(job)
	if err = windows.SetHandleInformation(job, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		return "", err
	}
	cmd.SysProcAttr.AdditionalInheritedHandles = []syscall.Handle{syscall.Handle(job)}
	if err = cmd.Start(); err != nil {
		return "", err
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		defer windows.CloseHandle(proc)
		err = windows.AssignProcessToJobObject(job, proc)
	}
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return "", err
	}
	return name, nil
}

func stopGroup(p state.Process, force bool, _ string) error {
	if p.Job == "" {
		// Processes started before job support only have a recorded leader.
		proc, err := os.FindProcess(p.PID)
		if err != nil {
			return err
		}
		defer proc.Release()
		return proc.Kill()
	}
	ptr, err := windows.UTF16PtrFromString(p.Job)
	if err != nil {
		return err
	}
	job, err := windows.CreateJobObject(nil, ptr)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(job)
	// CreateJobObject can open an existing name or return a fresh empty job.
	// Require membership of the already verified process before termination.
	var members struct {
		Assigned, Count uint32
		PIDs            [4096]uintptr
	}
	if err = windows.QueryInformationJobObject(job, windows.JobObjectBasicProcessIdList, uintptr(unsafe.Pointer(&members)), uint32(unsafe.Sizeof(members)), nil); err != nil {
		return err
	}
	if members.Count > uint32(len(members.PIDs)) {
		return ErrIdentity
	}
	for _, pid := range members.PIDs[:members.Count] {
		if int(pid) == p.PID {
			return windows.TerminateJobObject(job, 1)
		}
	}
	return ErrIdentity
}

func stopLaunched(pid int, jobName string) error {
	if jobName != "" {
		if ptr, err := windows.UTF16PtrFromString(jobName); err == nil {
			if job, err := windows.CreateJobObject(nil, ptr); err == nil {
				defer windows.CloseHandle(job)
				return windows.TerminateJobObject(job, 1)
			}
		}
	}
	if pid <= 1 {
		return nil
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer proc.Release()
	return proc.Kill()
}

func stopOrphanGroup(p state.Process, _ bool) error {
	if p.Job == "" {
		return ErrIdentity
	}
	ptr, err := windows.UTF16PtrFromString(p.Job)
	if err != nil {
		return err
	}
	job, err := windows.CreateJobObject(nil, ptr)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(job)
	var members struct {
		Assigned, Count uint32
		PID             uintptr
	}
	if err = windows.QueryInformationJobObject(job, windows.JobObjectBasicProcessIdList, uintptr(unsafe.Pointer(&members)), uint32(unsafe.Sizeof(members)), nil); err != nil {
		return err
	}
	if members.Assigned == 0 {
		return nil
	}
	return windows.TerminateJobObject(job, 1)
}

func groupGone(p state.Process) bool {
	if p.Job == "" {
		return false
	}
	ptr, err := windows.UTF16PtrFromString(p.Job)
	if err != nil {
		return false
	}
	job, err := windows.CreateJobObject(nil, ptr)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(job)
	var members struct {
		Assigned, Count uint32
		PID             uintptr
	}
	return windows.QueryInformationJobObject(job, windows.JobObjectBasicProcessIdList, uintptr(unsafe.Pointer(&members)), uint32(unsafe.Sizeof(members)), nil) == nil && members.Assigned == 0
}
