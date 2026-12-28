package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func signed(public ed25519.PublicKey, private ed25519.PrivateKey, manifest Manifest) []byte {
	payload, _ := json.Marshal(manifest)
	signature := ed25519.Sign(private, payload)
	data, _ := json.Marshal(envelope{Payload: base64.StdEncoding.EncodeToString(payload), Signature: base64.StdEncoding.EncodeToString(signature)})
	return data
}

func manifestFor(version, sha string, size int64) Manifest {
	return Manifest{
		Schema:  1,
		Version: version,
		Commit:  strings.Repeat("a", 40),
		Notes:   "Release notes",
		Artifacts: []Artifact{{
			OS: runtime.GOOS, Arch: runtime.GOARCH, Path: "launcher.bin", Size: size, SHA256: sha,
		}},
	}
}

func TestManifestVerification(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("binary")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	m := manifestFor("0.2.0", sha, int64(len(payload)))
	data := signed(public, private, m)
	got, err := ParseEnvelope(data, public)
	if err != nil || got.Version != "0.2.0" || got.Artifacts[0].SHA256 != sha {
		t.Fatal(got, err)
	}
	signedData, err := SignEnvelope(m, private)
	if err != nil {
		t.Fatal("sign envelope", err)
	}
	if got, err = ParseEnvelope(signedData, public); err != nil || got.Version != m.Version || got.Artifacts[0].SHA256 != sha {
		t.Fatal("signed envelope", got, err)
	}
	if _, err = SignEnvelope(m, ed25519.PrivateKey(make([]byte, ed25519.PrivateKeySize))); !errors.Is(err, ErrMetadata) {
		t.Fatal("invalid signing key accepted")
	}
	badSign := m
	badSign.Version = "v0.2.0"
	if _, err = SignEnvelope(badSign, private); !errors.Is(err, ErrMetadata) {
		t.Fatal("invalid manifest signed")
	}
	otherPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err = ParseEnvelope(data, otherPublic); !errors.Is(err, ErrSignature) {
		t.Fatal("wrong key accepted", err)
	}
	if _, err = ParseEnvelope([]byte(`{"schema":1}`), public); !errors.Is(err, ErrMetadata) {
		t.Fatal("unsigned metadata accepted", err)
	}
	var env envelope
	if err = json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	env.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	bad, _ := json.Marshal(env)
	if _, err = ParseEnvelope(bad, public); !errors.Is(err, ErrSignature) {
		t.Fatal("invalid signature accepted", err)
	}
	for _, broken := range []func(*Manifest){
		func(m *Manifest) { m.Schema = 2 },
		func(m *Manifest) { m.Version = "v0.2.0" },
		func(m *Manifest) { m.Commit = "short" },
		func(m *Manifest) { m.Artifacts[0].Path = "../escape" },
		func(m *Manifest) { m.Artifacts[0].SHA256 = strings.Repeat("A", 64) },
		func(m *Manifest) { m.Artifacts[0].Size = 0 },
		func(m *Manifest) { m.Artifacts = append(m.Artifacts, m.Artifacts[0]) },
	} {
		badManifest := m
		badManifest.Artifacts = append([]Artifact(nil), m.Artifacts...)
		broken(&badManifest)
		if _, err = ParseEnvelope(signed(public, private, badManifest), public); !errors.Is(err, ErrMetadata) {
			t.Fatal("invalid manifest accepted", badManifest, err)
		}
	}
	for _, badKey := range []string{"", "bad", base64.StdEncoding.EncodeToString(make([]byte, 16))} {
		if _, err = ParsePublicKey(badKey); !errors.Is(err, ErrKey) {
			t.Fatal("invalid key accepted", badKey, err)
		}
	}
	if _, err = ParsePublicKey(base64.StdEncoding.EncodeToString(public)); err != nil {
		t.Fatal(err)
	}
	if !Newer("0.1.0", "0.2.0") || Newer("0.2.0", "0.2.0") || Newer("0.3.0", "0.2.0") || Newer("dev+abc", "0.2.0") != true {
		t.Fatal("version comparison")
	}
	if !VersionMatches("0.2.0+abcdef", "0.2.0") || VersionMatches("0.21.0", "0.2.0") {
		t.Fatal("version match")
	}
}

func TestFetchDownloadAndBackup(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifactData := []byte("#!/bin/sh\necho test\n")
	sum := sha256.Sum256(artifactData)
	sha := hex.EncodeToString(sum[:])
	m := manifestFor("0.2.0", sha, int64(len(artifactData)))
	manifestData := signed(public, private, m)
	var redirect bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest.json":
			if redirect {
				http.Redirect(w, r, "/other", http.StatusFound)
				return
			}
			w.Write(manifestData)
		case "/releases/launcher.bin":
			w.Write(artifactData)
		case "/releases/truncated.bin":
			w.Write(artifactData[:2])
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	metadataURL := server.URL + "/releases/latest.json"
	transport := server.Client().Transport
	fetched, err := FetchManifest(context.Background(), metadataURL, public, transport)
	if err != nil || fetched.Version != "0.2.0" {
		t.Fatal("fetch", fetched, err)
	}
	artifact, err := SelectArtifact(fetched, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	u, err := ArtifactURL(metadataURL, artifact)
	if err != nil || u.String() != server.URL+"/releases/launcher.bin" {
		t.Fatal("artifact URL", u, err)
	}
	badPath := artifact
	badPath.Path = "../escape"
	if _, err = ArtifactURL(metadataURL, badPath); !errors.Is(err, ErrMetadata) {
		t.Fatal("traversal artifact accepted", err)
	}
	dataDir := filepath.Join(t.TempDir(), "data")
	if err = os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	staged, err := Download(context.Background(), metadataURL, artifact, transport, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(staged); err != nil || !bytes.Equal(content, artifactData) {
		t.Fatal("staged content", err)
	}
	if err = VerifyFile(staged, artifact.Size, artifact.SHA256); err != nil {
		t.Fatal(err)
	}
	if err = VerifyFile(staged, artifact.Size, strings.Repeat("0", 64)); !errors.Is(err, ErrIntegrity) {
		t.Fatal("digest mismatch accepted", err)
	}
	truncated := artifact
	truncated.Path = "truncated.bin"
	if _, err = Download(context.Background(), metadataURL, truncated, transport, dataDir); !errors.Is(err, ErrIntegrity) {
		t.Fatal("truncated download accepted", err)
	}
	redirect = true
	if _, err = FetchManifest(context.Background(), metadataURL, public, transport); !errors.Is(err, ErrRedirect) {
		t.Fatal("redirect accepted", err)
	}
	redirect = false
	executable := filepath.Join(t.TempDir(), "neosco-launcher")
	if err = os.WriteFile(executable, []byte("old binary"), 0755); err != nil {
		t.Fatal(err)
	}
	backup, err := PrepareBackup(executable, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(backup); err != nil || string(content) != "old binary" {
		t.Fatal("backup content", string(content), err)
	}
	check, err := Check(context.Background(), "0.1.0", metadataURL, public, transport, time.Unix(100, 0))
	if err != nil || !check.Available || check.Version != "0.2.0" || check.CheckedAt != 100 {
		t.Fatal("check result", check, err)
	}
}

func TestFailedReplacementPreservesInstalledFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "launcher.exe")
	if err := os.WriteFile(target, []byte("current"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(filepath.Join(dir, "missing"), target); err == nil {
		t.Fatal("replacement unexpectedly succeeded")
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "current" {
		t.Fatalf("lost installed launcher on replacement failure: %q, %v", got, err)
	}
}

func TestSelfCheck(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("not executable"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := SelfCheck(context.Background(), bad, "0.2.0"); !errors.Is(err, ErrSelfCheck) {
		t.Fatal("invalid executable accepted", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	good := filepath.Join(dir, "good")
	if err := os.WriteFile(good, []byte("#!/bin/sh\necho neosco-launcher 0.2.0+abc\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := SelfCheck(context.Background(), good, "0.2.0"); err != nil {
		t.Fatal(err)
	}
	wrong := filepath.Join(dir, "wrong")
	if err := os.WriteFile(wrong, []byte("#!/bin/sh\necho neosco-launcher 0.3.0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := SelfCheck(context.Background(), wrong, "0.2.0"); !errors.Is(err, ErrSelfCheck) {
		t.Fatal("wrong version accepted", err)
	}
}

type fakeRunning struct {
	exited  bool
	stopped bool
	stopErr error
}

func (r *fakeRunning) Exited() bool { return r.exited }
func (r *fakeRunning) Stop() error  { r.stopped = true; return r.stopErr }

type fakeSystem struct {
	calls         []string
	shutdownErr   error
	waitErr       error
	replaceErr    map[string]error
	startErrors   []error
	readyErrors   map[string]error
	restartErr    error
	replaces      [][2]string
	readyVersions []string
	restarts      []string
	running       []*fakeRunning
}

func (f *fakeSystem) RequestShutdown(plan Plan) error {
	f.calls = append(f.calls, "shutdown")
	return f.shutdownErr
}
func (f *fakeSystem) WaitParentExit(pid int, timeout time.Duration) error {
	f.calls = append(f.calls, "wait")
	return f.waitErr
}
func (f *fakeSystem) Replace(executable, source string, mode os.FileMode) error {
	f.calls = append(f.calls, "replace")
	f.replaces = append(f.replaces, [2]string{executable, source})
	if err := f.replaceErr[source]; err != nil {
		return err
	}
	return nil
}
func (f *fakeSystem) Start(executable, dataDir string) (Running, error) {
	f.calls = append(f.calls, "start")
	idx := len(f.running)
	f.running = append(f.running, &fakeRunning{})
	if idx < len(f.startErrors) && f.startErrors[idx] != nil {
		return nil, f.startErrors[idx]
	}
	return f.running[idx], nil
}
func (f *fakeSystem) Ready(runtimePath, adminURL, version string, timeout time.Duration, running Running) error {
	f.calls = append(f.calls, "ready")
	f.readyVersions = append(f.readyVersions, version)
	return f.readyErrors[version]
}
func (f *fakeSystem) StopService(kind string) error {
	f.calls = append(f.calls, "stop-service")
	return nil
}
func (f *fakeSystem) RestartService(kind string, restored bool) error {
	if restored {
		f.calls = append(f.calls, "restored-service")
	} else {
		f.calls = append(f.calls, "service")
	}
	f.restarts = append(f.restarts, kind)
	return f.restartErr
}

func planFixture(t *testing.T) (Plan, string) {
	t.Helper()
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dataDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("PRAGMA journal_mode=WAL; PRAGMA user_version=41; CREATE TABLE settings(value TEXT); INSERT INTO settings VALUES ('before')"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(StagedDir(dataDir)); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(filepath.Join(Dir(dataDir), "previous")); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(t.TempDir(), "neosco-launcher")
	if err := os.WriteFile(executable, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(StagedDir(dataDir), "launcher-new")
	content := []byte("new binary")
	if err := os.WriteFile(staged, content, 0700); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(Dir(dataDir), "previous", "neosco-launcher")
	if err := os.WriteFile(backup, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	plan := Plan{
		ParentPID:       42,
		Executable:      executable,
		Staged:          staged,
		Size:            int64(len(content)),
		Backup:          backup,
		DataDir:         dataDir,
		Version:         "0.2.0",
		PreviousVersion: "0.1.0",
		SHA256:          hex.EncodeToString(sum[:]),
		AdminURL:        "http://127.0.0.1:20000/neosco-launcher/",
		RuntimePath:     filepath.Join(dataDir, "runtime.json"),
		LogPath:         HelperLogPath(dataDir),
		WatchdogSeconds: 1,
	}
	if err := SaveFile(plan.RuntimePath, map[string]string{"url": "http://127.0.0.1:20000/neosco-launcher/", "localToken": "token"}); err != nil {
		t.Fatal(err)
	}
	return plan, dataDir
}

func TestApplyPlanSuccessAndRollback(t *testing.T) {
	plan, dataDir := planFixture(t)
	sys := &fakeSystem{}
	if err := ApplyPlan(plan, sys); err != nil {
		t.Fatal(err)
	}
	status, err := LoadStatus(StatusPath(dataDir))
	if err != nil || status.State != "succeeded" || status.CurrentVersion != "0.2.0" || status.PreviousVersion != "0.1.0" {
		t.Fatal("success status", status, err)
	}
	if strings.Join(sys.calls, ",") != "shutdown,wait,replace,start,ready" || sys.readyVersions[0] != "0.2.0" || sys.replaces[0][1] != plan.Staged {
		t.Fatal("success calls", sys.calls, sys.replaces, sys.readyVersions)
	}
	if _, err = os.Stat(plan.Staged); !os.IsNotExist(err) {
		t.Fatal("staged file remained")
	}

	plan, dataDir = planFixture(t)
	sys = &fakeSystem{readyErrors: map[string]error{"0.2.0": errors.New("not ready")}}
	err = ApplyPlan(plan, sys)
	if err == nil || !strings.Contains(err.Error(), "readiness") {
		t.Fatal("expected readiness failure", err)
	}
	status, err = LoadStatus(StatusPath(dataDir))
	if err != nil || status.State != "rolled-back" || status.CurrentVersion != "0.1.0" || !strings.Contains(status.Message, "readiness") {
		t.Fatal("rollback status", status, err)
	}
	if len(sys.replaces) != 2 || sys.replaces[1][1] != plan.Backup || len(sys.running) != 2 || !sys.running[0].stopped || strings.Join(sys.readyVersions, ",") != "0.2.0,0.1.0" {
		t.Fatal("rollback calls", sys.calls, sys.replaces, sys.running, sys.readyVersions)
	}

	plan, dataDir = planFixture(t)
	sys = &fakeSystem{startErrors: []error{errors.New("start failed"), nil}}
	err = ApplyPlan(plan, sys)
	if err == nil {
		t.Fatal("start failure not reported")
	}
	status, err = LoadStatus(StatusPath(dataDir))
	if err != nil || status.State != "rolled-back" || len(sys.running) != 2 {
		t.Fatal("start rollback", status, sys.calls, err)
	}

	plan, dataDir = planFixture(t)
	sys = &fakeSystem{waitErr: errors.New("did not exit")}
	if err = ApplyPlan(plan, sys); err == nil {
		t.Fatal("wait failure not reported")
	}
	status, _ = LoadStatus(StatusPath(dataDir))
	if status.State != "failed" || len(sys.replaces) != 0 || strings.Join(sys.calls, ",") != "shutdown,wait" {
		t.Fatal("wait failure state", status, sys.calls)
	}
	plan, dataDir = planFixture(t)
	sys = &fakeSystem{shutdownErr: errors.New("cannot request shutdown")}
	if err = ApplyPlan(plan, sys); err == nil {
		t.Fatal("shutdown failure not reported")
	}
	status, _ = LoadStatus(StatusPath(dataDir))
	if status.State != "failed" || strings.Join(sys.calls, ",") != "shutdown" {
		t.Fatal("shutdown failure state", status, sys.calls)
	}
}

func TestApplyPlanServiceManager(t *testing.T) {
	plan, dataDir := planFixture(t)
	plan.ServiceManager = "systemd"
	sys := &fakeSystem{}
	if err := ApplyPlan(plan, sys); err != nil {
		t.Fatal(err)
	}
	if strings.Join(sys.calls, ",") != "shutdown,wait,replace,service,ready" || strings.Join(sys.restarts, ",") != "systemd" || len(sys.running) != 0 {
		t.Fatal("service success", sys.calls, sys.restarts)
	}
	plan, dataDir = planFixture(t)
	plan.ServiceManager = "systemd"
	sys = &fakeSystem{readyErrors: map[string]error{"0.2.0": errors.New("bad service")}}
	if err := ApplyPlan(plan, sys); err == nil {
		t.Fatal("service failure not reported")
	}
	status, _ := LoadStatus(StatusPath(dataDir))
	if status.State != "rolled-back" || strings.Join(sys.restarts, ",") != "systemd,systemd" || len(sys.replaces) != 2 || sys.replaces[1][1] != plan.Backup {
		t.Fatal("service rollback", status, sys.calls, sys.restarts, sys.replaces)
	}
	if strings.Join(sys.calls, ",") != "shutdown,wait,replace,service,ready,stop-service,replace,restored-service,ready" {
		t.Fatal("rollback must restart and check the restored build", sys.calls)
	}
}

func TestPlanValidationAndTamper(t *testing.T) {
	plan, dataDir := planFixture(t)
	plan.ParentPID = 0
	if err := ApplyPlan(plan, &fakeSystem{}); !errors.Is(err, ErrMetadata) {
		t.Fatal("invalid plan accepted", err)
	}
	plan, dataDir = planFixture(t)
	if err := os.WriteFile(plan.Staged, []byte("tampered"), 0700); err != nil {
		t.Fatal(err)
	}
	sys := &fakeSystem{}
	if err := ApplyPlan(plan, sys); err == nil || !strings.Contains(err.Error(), "verification") {
		t.Fatal("tampered staged file accepted", err)
	}
	if len(sys.calls) != 0 {
		t.Fatal("tampered update contacted launcher", sys.calls)
	}
	status, err := LoadStatus(StatusPath(dataDir))
	if err != nil || status.State != "failed" {
		t.Fatal("tamper status", status, err)
	}
}

func TestApplyPlanServiceManagerKinds(t *testing.T) {
	for _, kind := range []string{"systemd", "launchd", "windows"} {
		if !ValidServiceManager(kind) {
			t.Fatal("valid service manager rejected", kind)
		}
		plan, dataDir := planFixture(t)
		plan.ServiceManager = kind
		sys := &fakeSystem{}
		if err := ApplyPlan(plan, sys); err != nil {
			t.Fatal(kind, err)
		}
		if strings.Join(sys.calls, ",") != "shutdown,wait,replace,service,ready" || strings.Join(sys.restarts, ",") != kind {
			t.Fatal("service manager calls", kind, sys.calls, sys.restarts)
		}
		status, err := LoadStatus(StatusPath(dataDir))
		if err != nil || status.State != "succeeded" {
			t.Fatal("service manager status", kind, status, err)
		}
	}
	if ValidServiceManager("") || ValidServiceManager("upstart") {
		t.Fatal("invalid service manager accepted")
	}
	plan, _ := planFixture(t)
	plan.ServiceManager = "upstart"
	if err := ApplyPlan(plan, &fakeSystem{}); !errors.Is(err, ErrMetadata) {
		t.Fatal("invalid service manager plan accepted", err)
	}
	if err := (DefaultSystem{}).RestartService("upstart", false); err == nil {
		t.Fatal("default restart accepted unknown service manager")
	}
	if runtime.GOOS != "windows" {
		if err := (DefaultSystem{}).RestartService("windows", true); err == nil {
			t.Fatal("platform mismatch accepted")
		}
	}
}

type migratedSystem struct {
	fakeSystem
	restored bool
}

func (m *migratedSystem) Ready(runtimePath, adminURL, version string, timeout time.Duration, running Running) error {
	db, err := sql.Open("sqlite", filepath.Join(filepath.Dir(runtimePath), "state.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	if version == "0.2.0" {
		_, err = db.Exec("PRAGMA user_version=42; ALTER TABLE settings RENAME TO upgraded")
		if err != nil {
			return err
		}
		return errors.New("candidate failed after migration")
	}
	var schema int
	var value string
	if err = db.QueryRow("PRAGMA user_version").Scan(&schema); err != nil {
		return err
	}
	if err = db.QueryRow("SELECT value FROM settings").Scan(&value); err != nil {
		return err
	}
	m.restored = schema == 41 && value == "before"
	if !m.restored {
		return errors.New("old launcher cannot reopen state")
	}
	return nil
}

func TestRollbackRestoresMigratedState(t *testing.T) {
	for _, manager := range []string{"", "systemd"} {
		t.Run("manager="+manager, func(t *testing.T) {
			plan, dir := planFixture(t)
			plan.ServiceManager = manager
			sys := &migratedSystem{}
			err := ApplyPlan(plan, sys)
			status, _ := LoadStatus(StatusPath(dir))
			if err == nil || !strings.Contains(err.Error(), "candidate failed after migration") || !sys.restored || status.State != "rolled-back" {
				t.Fatalf("failed recovery: %v %+v", err, status)
			}
			if manager != "" && !strings.Contains(strings.Join(sys.calls, ","), "service,stop-service,replace,restored-service") {
				t.Fatal(sys.calls)
			}
			if files, _ := filepath.Glob(filepath.Join(Dir(dir), "state-before-update-*")); len(files) > 0 {
				t.Fatal(files)
			}
		})
	}
}

func TestSnapshotFailureRestartsOriginalWithoutSwap(t *testing.T) {
	plan, dir := planFixture(t)
	if err := os.WriteFile(filepath.Join(dir, "state.db"), []byte("not a database"), 0600); err != nil {
		t.Fatal(err)
	}
	sys := &fakeSystem{}
	if err := ApplyPlan(plan, sys); err == nil || len(sys.replaces) != 0 || strings.Join(sys.readyVersions, ",") != plan.PreviousVersion {
		t.Fatal(err, sys.calls)
	}
}

func TestFailedSwapRestartsOnlyVerifiedPreviousImage(t *testing.T) {
	for _, changed := range []bool{false, true} {
		plan, data := planFixture(t)
		if changed {
			if err := os.WriteFile(plan.Executable, []byte("bad"), 0755); err != nil {
				t.Fatal(err)
			}
		}
		locked := errors.New("image in use")
		sys := &fakeSystem{replaceErr: map[string]error{plan.Staged: locked, plan.Backup: locked}}
		if err := ApplyPlan(plan, sys); !errors.Is(err, locked) {
			t.Fatalf("lost install failure: %v", err)
		}
		status, err := LoadStatus(StatusPath(data))
		if err != nil {
			t.Fatal(err)
		}
		if changed {
			if status.State != "failed" || len(sys.running) != 0 || len(sys.replaces) != 2 {
				t.Fatal("wrong image was allowed to start", status, sys.calls)
			}
		} else if status.State != "rolled-back" || len(sys.replaces) != 1 ||
			strings.Join(sys.readyVersions, ",") != plan.PreviousVersion {
			t.Fatal("unchanged launcher was not restarted", status, sys.calls)
		}
	}
}

func TestDesktopArtifactSelectionAndDownload(t *testing.T) {
	winBody := []byte("windows-installer-bytes")
	winSum := sha256.Sum256(winBody)
	winSHA := hex.EncodeToString(winSum[:])
	macBody := []byte("macos-dmg-bytes")
	macSum := sha256.Sum256(macBody)
	macSHA := hex.EncodeToString(macSum[:])

	m := Manifest{
		Schema:  1,
		Version: "0.7.7",
		Commit:  strings.Repeat("b", 40),
		Artifacts: []Artifact{
			{OS: "*", Arch: "*", Path: "wildcard.bin", Size: 1, SHA256: winSHA},
			{OS: "windowsdesktop", Arch: "amd64", Path: "neosco-launcher-0.7.7-windows-amd64-setup.exe", Size: int64(len(winBody)), SHA256: winSHA},
			{OS: "darwindesktop", Arch: "universal", Path: "neosco-launcher-0.7.7-macos-universal.dmg", Size: int64(len(macBody)), SHA256: macSHA},
		},
	}
	if _, err := SelectDesktopArtifact(m, "linux", "amd64"); !errors.Is(err, ErrArtifact) {
		t.Fatalf("expected ErrArtifact on linux (must not match wildcard), got %v", err)
	}
	winArt, err := SelectDesktopArtifact(m, "windows", "amd64")
	if err != nil || winArt.OS != "windowsdesktop" || winArt.Arch != "amd64" {
		t.Fatalf("windows desktop select: %v %v", winArt, err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		macArt, err := SelectDesktopArtifact(m, "darwin", arch)
		if err != nil || macArt.OS != "darwindesktop" || macArt.Arch != "universal" {
			t.Fatalf("darwin/%s desktop select: %v %v", arch, macArt, err)
		}
	}
	missing := Manifest{Schema: 1, Version: "0.7.7", Commit: m.Commit, Artifacts: m.Artifacts[:1]}
	if _, err := SelectDesktopArtifact(missing, "windows", "amd64"); !errors.Is(err, ErrArtifact) {
		t.Fatalf("expected ErrArtifact when desktop entry absent, got %v", err)
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/neosco-launcher-0.7.7-windows-amd64-setup.exe":
			_, _ = w.Write(winBody)
		case "/neosco-launcher-0.7.7-macos-universal.dmg":
			_, _ = w.Write(macBody)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	dataDir := t.TempDir()
	winPath, err := DownloadDesktop(context.Background(), server.URL+"/update.json", winArt, server.Client().Transport, dataDir)
	if err != nil || !strings.HasSuffix(winPath, ".exe") {
		t.Fatalf("DownloadDesktop win: %q %v", winPath, err)
	}
	if err := VerifyFile(winPath, winArt.Size, winArt.SHA256); err != nil {
		t.Fatal(err)
	}
	macArt, _ := SelectDesktopArtifact(m, "darwin", "arm64")
	macPath, err := DownloadDesktop(context.Background(), server.URL+"/update.json", macArt, server.Client().Transport, dataDir)
	if err != nil || !strings.HasSuffix(macPath, ".dmg") {
		t.Fatalf("DownloadDesktop mac: %q %v", macPath, err)
	}
	if err := VerifyFile(macPath, macArt.Size, macArt.SHA256); err != nil {
		t.Fatal(err)
	}
	if _, err := DownloadDesktop(context.Background(), server.URL+"/update.json", m.Artifacts[0], server.Client().Transport, dataDir); !errors.Is(err, ErrArtifact) {
		t.Fatalf("expected ErrArtifact for non-desktop artifact, got %v", err)
	}
	res := CheckDesktop(context.Background(), "0.7.6", server.URL+"/update.json", nil, server.Client().Transport, time.Unix(100, 0))
	if res.Supported {
		if res.KeyConfigured || res.Error == "" {
			t.Fatalf("expected missing key error on supported platform: %+v", res)
		}
	} else if res.Error == "" {
		t.Fatalf("expected unsupported error on %s/%s: %+v", runtime.GOOS, runtime.GOARCH, res)
	}
}
