package hosting

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestPackageProcessFixture(t *testing.T) {
	if os.Args[len(os.Args)-1] != "package-fixture" {
		return
	}
	payload, err := os.ReadFile(os.Args[len(os.Args)-2])
	if err != nil || string(payload) == "bad" {
		t.Fatal("rejected fixture")
	}
	if os.Getenv("APP_DB") == "" {
		t.Fatal("missing required test connection")
	}
	t.Fatal(http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(payload) })))
}

func TestProcessReleaseAndRecovery(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Claim(state.Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	_, user, err := db.Lookup("owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	binaries := map[string][]byte{}
	index := releases.Index{Schema: 1, Channel: "stable", Sequence: 1, Generated: time.Now().UTC()}
	for i, text := range []string{"first", "second", "bad", "serial"} {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		file, err := z.Create("version.txt")
		if err != nil {
			t.Fatal(err)
		}
		file.Write([]byte(text))
		if i == 0 {
			defaults, err := z.Create("neosco-application.json")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = defaults.Write([]byte(`{"schemaVersion":1,"args":["-test.run=^TestPackageProcessFixture$","--","{release}/version.txt","package-fixture"],"port":"{port}","probe":"http","health":"/from-package","compatibility":{"parallel":true,"minimumSchema":2,"maximumSchema":4},"requiredVariables":["APP_DB"]}`)); err != nil {
				t.Fatal(err)
			}
		}
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		item := releases.Artifact{Kind: "process", Component: "service", OS: "*", Arch: "*", Version: fmt.Sprintf("1.0.%d", i), Size: int64(b.Len()), SHA: fmt.Sprintf("%x", sha256.Sum256(b.Bytes())), Path: fmt.Sprintf("objects/%d.zip", i)}
		item.Source.ID = "example"
		item.Source.Ref = "refs/heads/main"
		item.Source.Commit = fmt.Sprintf("%040d", i+1)
		item.Compatibility.Minimum = 2
		item.Compatibility.Maximum = 4
		item.Compatibility.Parallel = i < 2
		binaries["/api/v1/repositories/example/download/"+item.Path] = b.Bytes()
		index.Artifacts = append(index.Artifacts, item)
	}
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/repositories":
			fmt.Fprint(w, `{"items":[{"key":"example"}],"pagination":{"page":1,"total_pages":1}}`)
		case "/api/v1/repositories/example/download/catalog.json":
			fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable"]}`)
		case "/api/v1/repositories/example/download/stable/index.json":
			json.NewEncoder(w).Encode(index)
		default:
			w.Write(binaries[r.URL.Path])
		}
	}))
	defer source.Close()
	if err = db.SetSource("owner", "lab", "builds", source.URL, rand.Text()); err != nil {
		t.Fatal(err)
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := state.Config{Kind: "process", Path: exe, Parallel: true, Health: "/ready", Args: []string{"-test.run=^TestPackageProcessFixture$", "--", "{release}/version.txt", "package-fixture"}}
	if err = h.Configure("owner", "lab", "server", cfg, true); err != nil {
		t.Fatal(err)
	}
	item := index.Artifacts[0]
	request := Approval{Release: state.Release{Source: "builds", Repository: "example", Channel: "stable", Component: "service", Version: item.Version, Commit: item.Source.Commit, SHA: item.SHA}, App: "server"}
	defaults, err := h.InspectDefaults(t.Context(), user, "lab", request, source.Client().Transport)
	if err != nil || defaults == nil || defaults.Health != "/from-package" {
		t.Fatal(defaults, err)
	}
	if history, err := db.History("lab", "server"); err != nil || len(history) != 0 {
		t.Fatal("inspection published a release", history, err)
	}
	if dirs, err := os.ReadDir(filepath.Join(db.DataDir(), "packages")); err != nil || len(dirs) != 0 {
		t.Fatal("inspection kept a package", dirs, err)
	}
	if _, err = h.InspectDefaults(t.Context(), state.Identity{Roles: map[string]string{"lab": "admin"}}, "lab", request, source.Client().Transport); err != ErrApproval {
		t.Fatal(err)
	}
	request.Schema = 3
	request.DatabaseReady = true
	request.UseDefaults = []string{"readiness"}
	if err = h.Deploy(t.Context(), user, "lab", request, source.Client().Transport); err != ErrRequiredVariable {
		t.Fatal(err)
	}
	if err = h.Deploy(t.Context(), state.Identity{Roles: map[string]string{"lab": "operator"}}, "lab", request, source.Client().Transport); err != ErrApproval {
		t.Fatal(err)
	}
	if err = h.SetSecret("owner", "lab", "server", "APP_DB", rand.Text(), false, nil); err != nil {
		t.Fatal(err)
	}
	defer h.Change("owner", "lab", "server", "stop")
	deploy := func(i int, downtime bool, schema int, rollback int64) error {
		item := index.Artifacts[i]
		return h.Deploy(t.Context(), user, "lab", Approval{Release: state.Release{Source: "builds", Repository: "example", Channel: "stable", Component: "service", Version: item.Version, Commit: item.Source.Commit, SHA: item.SHA}, App: "server", DatabaseReady: true, Schema: schema, Downtime: downtime, Rollback: rollback}, source.Client().Transport)
	}
	check := func(want string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/lab/server/", nil))
		if w.Body.String() != want {
			t.Fatal("unexpected version", w.Body.String())
		}
	}
	if err = deploy(0, false, 1, 0); err != ErrSchema {
		t.Fatal("incompatible schema allowed", err)
	}
	if err = h.Deploy(t.Context(), user, "lab", request, source.Client().Transport); err != nil {
		t.Fatal(err)
	}
	if fresh, err := db.Applications("lab"); err != nil || fresh[0].Desired.Health != "/from-package" || fresh[0].Desired.Path != exe {
		t.Fatal("selected defaults were not applied", err)
	}
	check("first")
	if err = h.Change("owner", "lab", "server", "stop"); err != nil {
		t.Fatal(err)
	}
	if err = h.Change("owner", "lab", "server", "start"); err != nil {
		t.Fatal(err)
	}
	check("first")
	withoutEntry := cfg
	withoutEntry.Args = nil
	if err = h.Configure("owner", "lab", "server", withoutEntry, false); err != state.ErrInvalid {
		t.Fatal("erased package binding", err)
	}
	edited := cfg
	edited.WorkingDir = t.TempDir()
	if err = h.Configure("owner", "lab", "server", edited, false); err != nil {
		t.Fatal(err)
	}
	apps, err := db.Applications("lab")
	if err != nil || apps[0].Desired.Package == "" || apps[0].Desired.Release == nil || !apps[0].Desired.ReleaseParallel || apps[0].Active.WorkingDir != "" || apps[0].Desired.WorkingDir != edited.WorkingDir {
		t.Fatal("did not preserve installed package", err)
	}
	if err = h.Restart("owner", "lab", "server", true); err != ErrAction {
		t.Fatal("applied pending settings on restart", err)
	}
	check("first")
	history, err := db.History("lab", "server")
	if err != nil || len(history) != 1 {
		t.Fatal("first record missing")
	}
	if err = h.Change("owner", "lab", "server", "stop"); err != nil {
		t.Fatal(err)
	}
	if err = h.Change("owner", "lab", "server", "start"); err != ErrAction {
		t.Fatal("start applied pending settings", err)
	}
	if err = deploy(1, false, 3, 0); err != nil {
		t.Fatal(err)
	}
	if err = h.Restart("owner", "lab", "server", false); err != nil {
		t.Fatal("parallel restart", err)
	}
	check("second")
	if err = deploy(0, false, 8, history[0].ID); err != ErrSchema {
		t.Fatal("incompatible rollback", err)
	}
	if err = deploy(0, false, 3, history[0].ID); err != nil {
		t.Fatal(err)
	}
	check("first")
	if err = deploy(2, false, 3, 0); err != ErrDowntime {
		t.Fatal("expected downtime confirmation", err)
	}
	if err = deploy(2, true, 3, 0); err != ErrStart {
		t.Fatal("expected bad package failure", err)
	}
	check("first")
	if err = deploy(3, true, 3, 0); err != nil {
		t.Fatal(err)
	}
	if err = h.Restart("owner", "lab", "server", false); err != ErrDowntime {
		t.Fatal("unconfirmed restart", err)
	}
	check("serial")
	if err = h.Restart("owner", "lab", "server", true); err != nil {
		t.Fatal("serial restart", err)
	}
	check("serial")
	for _, action := range []string{"stop", "start", "restart", "stop"} {
		results, err := h.ControlEnvironment(t.Context(), "owner", "lab", action, true)
		if err != nil || len(results) != 1 || (action != "stop" && results[0].Status != "started") {
			t.Fatal("group process transition", results, err)
		}
		if action != "stop" {
			check("serial")
		}
	}
	if err = h.SetSecret("owner", "lab", "server", "APP_DB", rand.Text(), false, nil); err != nil {
		t.Fatal(err)
	}
	results, err := h.ControlEnvironment(t.Context(), "owner", "lab", "start", false)
	if err != nil || results[0].Status != "review credentials" {
		t.Fatal("unexpected new grant applied", results, err)
	}
}
