package hosting

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestStaticDeployment(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "private"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Claim(state.Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	_, owner, err := db.Lookup("owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	packages := map[string][]byte{}
	index := releases.Index{Schema: 1, Channel: "stable", Generated: time.Now().UTC(), Sequence: 1}
	for i := 1; i <= 5; i++ {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		for _, file := range []string{"index.html", fmt.Sprintf("app.%08d.js", i)} {
			w, err := z.Create(file)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(w, "site %d", i)
		}
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		file := fmt.Sprintf("objects/%d.zip", i)
		a := releases.Artifact{Kind: "static", Component: "site", Version: fmt.Sprintf("1.0.%d", i), Path: file, OS: "*", Arch: "*", Size: int64(b.Len()), SHA: fmt.Sprintf("%x", sha256.Sum256(b.Bytes()))}
		a.Compatibility.Standalone = true
		a.Source.ID = "test"
		a.Source.Ref = "refs/heads/main"
		a.Source.Commit = fmt.Sprintf("%040d", i)
		index.Artifacts = append(index.Artifacts, a)
		packages[file] = b.Bytes()
	}
	var corrupt, deny, revoke, conflict, missing, recovered atomic.Bool
	token := rand.Text()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || deny.Load() {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/api/v1/repositories":
			fmt.Fprint(w, `{"items":[{"key":"test"},{"key":"second"}],"pagination":{"page":1,"total_pages":1}}`)
		case "/api/v1/repositories/second/download/stable/index.json":
			if missing.Load() {
				w.WriteHeader(403)
				return
			}
			other := index
			other.Artifacts = append([]releases.Artifact(nil), index.Artifacts...)
			if conflict.Load() {
				other.Sequence = 2
				other.Artifacts[1].SHA = strings.Repeat("b", 64)
			} else if recovered.Load() {
				other.Sequence = 3
			}
			json.NewEncoder(w).Encode(other)
		case "/api/v1/repositories/test/download/catalog.json", "/api/v1/repositories/second/download/catalog.json":
			fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable"]}`)
		case "/api/v1/repositories/test/download/stable/index.json":
			json.NewEncoder(w).Encode(index)
		default:
			data, ok := packages[strings.TrimPrefix(r.URL.Path, "/api/v1/repositories/test/download/")]
			if !ok {
				w.WriteHeader(404)
				return
			}
			if revoke.Load() {
				deny.Store(true)
			}
			if corrupt.Load() {
				w.Write(make([]byte, len(data)))
				return
			}
			w.Write(data)
		}
	}))
	defer server.Close()
	if err = db.SetSource("owner", "lab", "store", server.URL, token); err != nil {
		t.Fatal(err)
	}
	host, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	required := []string{"second"}
	deploy := func(i int, create bool, rollback int64) error {
		a := index.Artifacts[i-1]
		return host.Deploy(t.Context(), owner, "lab", Approval{App: "site", Create: create, Rollback: rollback, Release: state.Release{Required: required, Source: "store", Repository: "test", Channel: "stable", Component: "site", Version: a.Version, SHA: a.SHA, Commit: a.Source.Commit}}, server.Client().Transport)
	}
	get := func(path string) string {
		w := httptest.NewRecorder()
		host.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/lab/site/"+path, nil))
		return w.Body.String()
	}
	t.Run("archive policy", func(t *testing.T) {
		t.Setenv("NEOSCO_RELEASE_MAX_FILES", "1")
		if err := deploy(1, true, 0); err != releases.ErrLimit {
			t.Fatal(err)
		}
	})
	if err = deploy(1, true, 0); err != nil {
		t.Fatal(err)
	}
	if get("") != "site 1" {
		t.Fatal("not published")
	}
	history, err := db.History("lab", "site")
	if err != nil || len(history) != 1 {
		t.Fatal("missing history")
	}
	if err = host.Change("owner", "lab", "site", "stop"); err != nil {
		t.Fatal(err)
	}
	deny.Store(true)
	if err = host.Change("owner", "lab", "site", "start"); err != nil || get("") != "site 1" {
		t.Fatal("start installed site", err)
	}
	deny.Store(false)
	if err = db.ConfigureUser("owner", state.Identity{Username: "ops", Roles: map[string]string{"lab": "operator"}}, &state.Account{Salt: []byte{1}, Hash: []byte{2}}, true); err != nil {
		t.Fatal(err)
	}
	_, operator, err := db.Lookup("ops")
	if err != nil {
		t.Fatal(err)
	}
	global := owner
	owner = operator
	if err = deploy(2, false, 0); err != ErrApproval {
		t.Fatal("unapproved version", err)
	}
	owner = global
	required = nil
	if err = deploy(2, false, 0); !errors.Is(err, ErrApproval) {
		t.Fatal("removed shared requirement", err)
	}
	required = []string{"second"}
	missing.Store(true)
	if err = deploy(2, false, 0); !errors.Is(err, releases.ErrAccess) || get("") != "site 1" {
		t.Fatal("missing grant", err)
	}
	missing.Store(false)
	conflict.Store(true)
	if err = deploy(2, false, 0); !errors.Is(err, releases.ErrConflict) || get("") != "site 1" {
		t.Fatal("mismatched digest", err)
	}
	conflict.Store(false)
	recovered.Store(true)
	corrupt.Store(true)
	if err = deploy(2, false, 0); !errors.Is(err, releases.ErrIntegrity) || get("") != "site 1" {
		t.Fatal("corruption changed route", err)
	}
	corrupt.Store(false)
	revoke.Store(true)
	if err = deploy(2, false, 0); !errors.Is(err, releases.ErrAccess) || get("") != "site 1" {
		t.Fatal("revoked grant applied", err)
	}
	revoke.Store(false)
	deny.Store(false)
	done := make(chan error, 1)
	go func() { done <- deploy(2, false, 0) }()
loop:
	for {
		select {
		case err = <-done:
			if err != nil {
				t.Fatal(err)
			}
			break loop
		default:
			if body := get(""); body != "site 1" && body != "site 2" {
				t.Fatalf("broken switch %q", body)
			}
		}
	}
	if get("") != "site 2" || get("app.00000001.js") != "site 1" {
		t.Fatal("old asset not retained")
	}
	owner = operator
	if err = deploy(1, false, history[0].ID); err != nil || get("") != "site 1" {
		t.Fatal("rollback failed", err)
	}
	owner = global
	if err = deploy(3, false, 0); err != nil || get("") != "site 3" {
		t.Fatal("third release failed", err)
	}
	history, err = db.History("lab", "site")
	if err != nil || len(history) != 3 {
		t.Fatal("retention failed")
	}
	if err = host.SetRetention("owner", "lab", "site", 5); err != nil {
		t.Fatal(err)
	}
	if err = deploy(4, false, 0); err != nil || get("") != "site 4" {
		t.Fatal("fourth release failed", err)
	}
	if err = deploy(5, false, 0); err != nil || get("") != "site 5" {
		t.Fatal("fifth release failed", err)
	}
	history, err = db.History("lab", "site")
	if err != nil || len(history) != 5 {
		t.Fatal("raised retention failed", len(history), err)
	}
	if err = host.SetRetention("owner", "lab", "site", 2); err != nil {
		t.Fatal(err)
	}
	history, err = db.History("lab", "site")
	if err != nil || len(history) != 2 || history[0].Release.Version != "1.0.5" || history[1].Release.Version != "1.0.4" {
		t.Fatal("lowered retention history", history, err)
	}
	entries, err := os.ReadDir(filepath.Join(db.DataDir(), "packages"))
	if err != nil || len(entries) != 2 {
		t.Fatal("old installed versions were not removed", entries, err)
	}
	kept := map[string]bool{history[0].Config.Path: true, history[1].Config.Path: true}
	for _, entry := range entries {
		if !kept[entry.Name()] {
			t.Fatal("unexpected installed version remained", entry.Name())
		}
	}
}
