package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestResetAdminAllowlistOffline(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SetAdminAllowlist("owner", []string{"192.0.2.1/32"}); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = run(t.Context(), []string{"reset-admin-allowlist", "--data-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "default loopback") {
		t.Fatal("missing confirmation", out.String())
	}
	db, err = state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	entries, err := db.AdminAllowlist()
	if err != nil || strings.Join(entries, " ") != strings.Join(state.DefaultAdminAllowlist(), " ") {
		t.Fatal("allowlist not restored", entries, err)
	}
}

func TestResetAdminAllowlistRunningEngine(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	token := rand.Text()
	called := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Method != "POST" || r.URL.Path != "/api/v1/access/allowlist/reset" ||
			r.Header.Get("X-Neosco-Local-Token") != token ||
			r.Header.Get("Origin") != "https://"+r.Host ||
			r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "bad request", 400)
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	rt := discovery{URL: server.URL + "/", LocalToken: token}
	data, _ := json.Marshal(rt)
	if err = os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	// The test server uses a private certificate; inject its transport for this call.
	oldTransport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = oldTransport }()
	var out bytes.Buffer
	if err = run(context.Background(), []string{"reset-admin-allowlist", "--data-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	if !called || !strings.Contains(out.String(), "default loopback") {
		t.Fatal("running engine endpoint was not used", called, out.String())
	}
}
