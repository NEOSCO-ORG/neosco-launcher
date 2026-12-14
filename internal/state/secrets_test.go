package state

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestSecretIsolation(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"one", "two", "web"} {
		kind := "process"
		if key == "web" {
			kind = "static"
		}
		if err = s.ConfigureApp("owner", "lab", key, Config{Kind: kind}, true); err != nil {
			t.Fatal(err)
		}
	}
	value := rand.Text()
	for _, name := range []string{"LD_PRELOAD", "PORT", "PATH", "NODE_OPTIONS", "INVALID=VAR"} {
		if err = s.SetSecret("owner", "lab", "one", name, value, false); err == nil {
			t.Fatal("reserved name accepted")
		}
	}
	if err = s.SetSecret("owner", "lab", "web", "APP_SECRET", value, false); err == nil {
		t.Fatal("assigned to static site")
	}
	if err = s.SetSecret("owner", "lab", "one", "APP_SECRET", value, false); err != nil {
		t.Fatal(err)
	}
	if err = s.SetSecret("owner", "lab", "one", "APP_SECRET", "", false); err != nil {
		t.Fatal(err)
	}
	apps, err := s.Applications("lab")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.Key == "web" {
			continue
		}
		vars, err := s.ProcessSecrets(a)
		if err != nil {
			t.Fatal(err)
		}
		if a.Key == "one" && (vars["APP_SECRET"] != value || a.SecretRevision != 1) || a.Key == "two" && len(vars) > 0 {
			t.Fatal("grant isolation")
		}
	}
	events, err := s.Audit()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal([]any{apps, events})
	if bytes.Contains(b, []byte(value)) {
		t.Fatal("value disclosed")
	}
	if err = s.SetSecret("owner", "lab", "one", "APP_SECRET", "", true); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ProcessSecrets(apps[0]); err != ErrStale {
		t.Fatal("stale grants accepted")
	}
}
