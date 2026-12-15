package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/service"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

// The managed application reports its own PID and direct address. The test
// checks both independently of the launcher's persisted process record.
func TestNativeServiceChild(t *testing.T) {
	if os.Args[len(os.Args)-1] != "service-fixture" || os.Getenv("PORT") == "" {
		return
	}
	srv := http.Server{Addr: "127.0.0.1:" + os.Getenv("PORT")}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/check-logging" {
			fmt.Println("log after upgrade")
		}
		fmt.Fprintf(w, "%d %s", os.Getpid(), srv.Addr)
	})
	// Bound the fixture lifetime even if the job is interrupted during a restart.
	time.AfterFunc(4*time.Minute, func() { srv.Close() })
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		t.Fatal(err)
	}
}

func TestNativeServiceLifecycle(t *testing.T) {
	bin := os.Getenv("NEOSCO_TEST_SERVICE_DIR")
	if bin == "" {
		t.Skip("requires two test engines on a disposable hosted runner")
	}
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Fatal("native registration drill requires a disposable hosted runner")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	current, err := service.Query()
	must(err)
	if current.Installed {
		t.Fatal("refusing to change an existing service")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	must(err)
	data := filepath.Join(dir, "application data")
	exe := filepath.Join(dir, "test launcher")
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
		exe += ext
	}
	installBinary := func(version string) {
		t.Helper()
		src, err := os.Open(filepath.Join(bin, "engine-"+version+ext))
		must(err)
		defer src.Close()
		dst, err := os.OpenFile(exe+".next", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
		must(err)
		_, err = io.Copy(dst, src)
		must(dst.Close())
		must(err)
		must(os.Rename(exe+".next", exe))
	}
	installBinary("0.0.1")
	fixture, err := os.Executable()
	must(err)
	db, err := state.Open(data, "")
	must(err)
	_, err = db.CreateEnvironment("tester", "lab", "Lab")
	must(err)
	must(db.ConfigureApp("tester", "lab", "service", state.Config{
		Kind: "process", Path: fixture, Health: "/",
		Args: []string{"-test.run=^TestNativeServiceChild$", "--", "service-fixture"},
	}, true))
	must(db.SetSupervision("tester", "lab", "service", state.Supervision{
		Startup: "always", StartSeconds: 30, Failures: 3, Backoff: 10, Limit: 3,
	}))
	must(db.Close())

	command := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, exe, append([]string{"service"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("service %s: %v (%s)", args[0], err, out)
		}
		return string(out)
	}
	wait := func(description string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(40 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				st, err := service.Query()
				t.Fatalf("timed out waiting for %s (installed %t, running %t, error %v)", description, st.Installed, st.Running, err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	get := func(url string) string {
		res, err := client.Get(url)
		if err != nil {
			return ""
		}
		defer res.Body.Close()
		b, err := io.ReadAll(io.LimitReader(res.Body, 2048))
		if err != nil || res.StatusCode != http.StatusOK {
			return ""
		}
		return string(b)
	}

	path := filepath.Join(data, "runtime.json")
	var child, direct string
	var enginePID int
	ready := func(version string) {
		t.Helper()
		var rt discovery
		wait("new service runtime and readiness", func() bool {
			b, err := os.ReadFile(path)
			if err != nil || json.Unmarshal(b, &rt) != nil || rt.PID == 0 || rt.PID == enginePID ||
				rt.ServiceManager != service.PlatformManager() || rt.Version != version {
				return false
			}
			return get(strings.TrimSuffix(rt.URL, "/")+"/readyz") != ""
		})
		enginePID = rt.PID
		var reply string
		wait("the managed application", func() bool {
			reply = get("http://" + rt.PublicAddress + "/lab/service/")
			return len(strings.Fields(reply)) == 2
		})
		if child == "" {
			child = reply
			direct = "http://" + strings.Fields(reply)[1] + "/"
		}
		if reply != child || get(direct) != child {
			t.Fatal("the managed application was replaced")
		}
		if !strings.Contains(command("status"), "installed, running") {
			t.Fatal("service manager does not report the running instance")
		}
		t.Logf("%s version %s is ready with the expected child", rt.ServiceManager, version)
	}
	stopped := func() bool {
		st, err := service.Query()
		_, fileErr := os.Stat(path)
		return err == nil && st.Installed && !st.Running && os.IsNotExist(fileErr)
	}
	command("install", "--data-dir", data)
	installed := true
	defer func() {
		if installed {
			// Unregister only the service created by this test.
			command("uninstall")
		}
	}()
	ready("0.0.1")
	command("restart")
	ready("0.0.1")
	command("stop")
	wait("ordinary service stop", stopped)
	if get(direct) != child {
		t.Fatal("ordinary service stop terminated the managed application")
	}
	installBinary("0.0.2")
	command("start")
	ready("0.0.2")
	if get(direct+"check-logging") != child {
		t.Fatal("application became unavailable after replacement")
	}
	wait("log reader after upgrade", func() bool {
		b, err := os.ReadFile(filepath.Join(data, "logs", "lab", "service.log"))
		return err == nil && strings.Contains(string(b), "log after upgrade")
	})
	out := command("stop", "--stop-all", "--data-dir", data)
	if !strings.Contains(out, "Stopped 1 applications.") {
		t.Fatal("explicit stop-all did not stop the managed application")
	}
	wait("explicit stop-all", func() bool { return stopped() && get(direct) == "" })
	command("uninstall")
	installed = false
	wait("service removal", func() bool {
		st, err := service.Query()
		return err == nil && !st.Installed
	})
	db, err = state.Open(data, "")
	must(err)
	defer db.Close()
	apps, err := db.Applications("lab")
	must(err)
	if len(apps) != 1 || apps[0].Key != "service" || apps[0].Active != nil {
		t.Fatal("uninstall lost application data or left the application active")
	}
}
