package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/service"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/update"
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
		t.Skip("requires test engines on a disposable hosted runner")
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
	must(update.CopyFileSync(filepath.Join(bin, "engine-0.0.1"+ext), exe, 0755))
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
			// A failed assertion can leave the fixture and its log reader
			// running. Uninstall alone deliberately preserves applications.
			if _, err := os.Stat(path); err == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				if err := exec.CommandContext(ctx, exe, "service", "stop", "--stop-all", "--data-dir", data).Run(); err != nil {
					t.Logf("fixture cleanup before service removal: %v", err)
				}
			}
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
	command("start")
	ready("0.0.1")
	applyTestUpdate(t, exe, data, filepath.Join(bin, "engine-0.0.2"+ext), "0.0.2", "succeeded")
	ready("0.0.2")
	marker := filepath.Join(data, "test-candidate")
	must(os.WriteFile(marker, []byte("pending"), 0600))
	applyTestUpdate(t, exe, data, filepath.Join(bin, "engine-0.0.3"+ext), "0.0.3", "rolled-back")
	ready("0.0.2")
	committed, err := os.ReadFile(marker)
	must(err)
	if string(committed) != "committed" {
		t.Fatal("the unready candidate did not commit its test change")
	}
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
	envs, err := db.Environments()
	must(err)
	if len(envs) != 1 || envs[0].Key != "lab" {
		t.Fatal("rollback failed to recover the pre-update database")
	}
	apps, err := db.Applications("lab")
	must(err)
	if len(apps) != 1 || apps[0].Key != "service" || apps[0].Active != nil {
		t.Fatal("uninstall lost application data or left the application active")
	}
}

// Serve the real build on loopback with a disposable signing key. Keep TLS
// trust scoped to the test transport. No runner or service trust changes.
func applyTestUpdate(t *testing.T, exe, data, candidate, version, expected string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	runtimeFile := filepath.Join(data, "runtime.json")
	var rt discovery
	b, err := os.ReadFile(runtimeFile)
	must(err)
	must(json.Unmarshal(b, &rt))
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	payload, err := os.ReadFile(candidate)
	must(err)
	signed, err := update.SignEnvelope(update.Manifest{
		Schema: 1, Version: version, Commit: strings.Repeat("a", 40),
		Artifacts: []update.Artifact{{
			OS: runtime.GOOS, Arch: runtime.GOARCH, Path: "engine",
			Size: int64(len(payload)), SHA256: fmt.Sprintf("%x", sha256.Sum256(payload)),
		}},
	}, private)
	must(err)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/update.json":
			w.Write(signed)
		case "/engine":
			w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	url, transport := server.URL+"/update.json", server.Client().Transport
	manifest, err := update.FetchManifest(t.Context(), url, public, transport)
	must(err)
	if !update.Newer(rt.Version, manifest.Version) {
		t.Fatal("expected a newer candidate")
	}
	artifact, err := update.SelectArtifact(manifest, runtime.GOOS, runtime.GOARCH)
	must(err)
	staged, err := update.Download(t.Context(), url, artifact, transport, data)
	must(err)
	must(update.SelfCheck(t.Context(), staged, manifest.Version))
	backup, err := update.PrepareBackup(exe, data)
	must(err)
	plan := update.Plan{
		ParentPID: rt.PID, Executable: exe, DataDir: data, RuntimePath: runtimeFile,
		Staged: staged, Backup: backup, Version: manifest.Version, PreviousVersion: rt.Version,
		SHA256: artifact.SHA256, Size: artifact.Size, AdminURL: rt.URL, ServiceManager: rt.ServiceManager,
		WatchdogSeconds: 8, LogPath: update.HelperLogPath(data),
	}
	planFile := update.PlanPath(data)
	must(update.SavePlan(planFile, plan))
	must(update.SpawnHelper(backup, planFile, plan.LogPath))
	deadline := time.Now().Add(70 * time.Second)
	for {
		if _, err := os.Stat(planFile); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("update helper did not finish")
		}
		time.Sleep(200 * time.Millisecond)
	}
	result, err := update.LoadStatus(update.StatusPath(data))
	must(err)
	want := version
	if expected == "rolled-back" {
		want = rt.Version
		if !strings.Contains(result.Message, "readiness timed out") {
			t.Fatalf("unexpected failure reason: %s", result.Message)
		}
	}
	if result.State != expected || result.CurrentVersion != want || result.TargetVersion != version ||
		result.PreviousVersion != rt.Version || result.TargetSHA256 != artifact.SHA256 {
		t.Fatalf("unexpected update outcome: %+v", result)
	}
	t.Logf("signed %s update %s, current version %s", version, expected, want)
}
