//go:build !windows

package hosting

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestStopFixture(t *testing.T) {
	mode := os.Getenv("STOP_FIXTURE")
	if mode == "" {
		return
	}
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(ch)
	if err := os.WriteFile("ready", nil, 0600); err != nil {
		t.Fatal(err)
	}
	received := <-ch
	if err := os.WriteFile("received", []byte(received.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if mode == "ignore" {
		time.Sleep(30 * time.Second)
	}
}

func TestGracefulStop(t *testing.T) {
	for _, tc := range []struct {
		mode, initial string
		signal        syscall.Signal
		timeout       int
	}{
		{"graceful", "INT", syscall.SIGINT, 5},
		{"ignore", "TERM", syscall.SIGTERM, 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe, "-test.run=^TestStopFixture$")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "STOP_FIXTURE="+tc.mode)
			detach(cmd)
			if _, err = startGroup(cmd); err != nil {
				t.Fatal(err)
			}
			defer cmd.Process.Kill()
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			deadline := time.Now().Add(8 * time.Second)
			for {
				if _, err = os.Stat(filepath.Join(dir, "ready")); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("child did not become ready")
				}
				time.Sleep(10 * time.Millisecond)
			}
			p, err := identify(cmd.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err = terminateWith(p, state.Supervision{StopSignal: tc.initial, StopSeconds: tc.timeout}); err != nil {
				t.Fatal(err)
			}
			result := <-done
			if tc.mode == "ignore" {
				if result == nil || time.Since(start) < time.Second || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Fatal("timeout did not force exit", result)
				}
			} else if result != nil {
				t.Fatal(result)
			}
			data, err := os.ReadFile(filepath.Join(dir, "received"))
			if err != nil || string(data) != tc.signal.String() {
				t.Fatal("wrong initial signal", string(data), err)
			}
		})
	}
}
