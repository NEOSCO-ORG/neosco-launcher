package hosting

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

func TestJobFixture(t *testing.T) {
	switch os.Getenv("JOB_FIXTURE") {
	case "parent":
		for {
			if _, err := os.Stat("start"); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		child := exec.Command(exe, "-test.run=^TestJobFixture$")
		child.Env = append(os.Environ(), "JOB_FIXTURE=child")
		if err = child.Start(); err != nil {
			t.Fatal(err)
		}
		defer child.Process.Kill()
		if err = os.WriteFile("child", []byte(fmt.Sprint(child.Process.Pid)), 0600); err != nil {
			t.Fatal(err)
		}
		child.Wait()
	case "child":
		time.Sleep(30 * time.Second)
	}
}
func TestWindowsJobDescendants(t *testing.T) {
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	parent := exec.Command(exe, "-test.run=^TestJobFixture$")
	parent.Env = append(os.Environ(), "JOB_FIXTURE=parent")
	parent.Dir = dir
	detach(parent)
	job, err := startGroup(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Process.Kill()
	go parent.Wait()
	leader, err := identify(parent.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	leader.Job = job
	if err = os.WriteFile(filepath.Join(dir, "start"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	var pid int
	for i := 0; i < 100; i++ {
		b, _ := os.ReadFile(filepath.Join(dir, "child"))
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		if pid > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if pid <= 0 {
		t.Fatal("missing descendant")
	}
	if err = terminate(leader); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		exists, err := process.PidExists(int32(pid))
		if err == nil && !exists {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("descendant survived job termination")
}
