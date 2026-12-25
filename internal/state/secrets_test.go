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

func TestSharedSecretDelegation(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, env := range []string{"first", "second"} {
		_, err = s.CreateEnvironment("owner", env, env)
		check(err)
		check(s.ConfigureApp("owner", env, "worker", Config{Kind: "process"}, true))
	}
	c := SharedChange{Name: "APP_TOKEN", Value: rand.Text(), Environments: []string{"first"}}
	check(s.SaveShared("owner", c))
	if s.GrantShared("admin", "second", "worker", c.Name, false) != ErrMissing {
		t.Fatal("undelegated grant accepted")
	}
	read := func(want string) Application {
		t.Helper()
		apps, err := s.Applications("first")
		check(err)
		values, err := s.ProcessSecrets(apps[0])
		check(err)
		if values[c.Name] != want {
			t.Fatal("wrong shared value")
		}
		return apps[0]
	}
	read("")
	metadata := func() Shared {
		t.Helper()
		items, err := s.SharedSecrets("")
		check(err)
		if len(items) != 1 {
			t.Fatal("secret missing")
		}
		return items[0]
	}
	c.Revision = metadata().Revision
	check(s.GrantShared("admin", "first", "worker", c.Name, false))
	a := read(c.Value)
	if s.SaveShared("owner", c) != ErrStale {
		t.Fatal("ignored new consumer")
	}
	if s.SetSecret("owner", "first", "worker", c.Name, rand.Text(), false) != ErrInvalid {
		t.Fatal("shadowed grant")
	}
	check(s.RotateKey("owner"))
	read(c.Value)
	c.Revision = metadata().Revision
	c.Value = rand.Text()
	check(s.SaveShared("owner", c))
	if _, err = s.ProcessSecrets(a); err != ErrStale {
		t.Fatal("stale grant")
	}
	a = read(c.Value)
	c.Revision = metadata().Revision
	c.Environments = nil
	c.Value = ""
	check(s.SaveShared("owner", c))
	if _, err = s.ProcessSecrets(a); err != ErrStale {
		t.Fatal("revoked process not marked pending")
	}
	read("")
	c.Revision = metadata().Revision
	c.Environments = []string{"first"}
	check(s.SaveShared("owner", c))
	read("")
	check(s.SetSecret("owner", "first", "worker", c.Name, rand.Text(), false))
	if s.GrantShared("admin", "first", "worker", c.Name, false) != ErrInvalid {
		t.Fatal("shadowed local value")
	}
	check(s.SetSecret("owner", "first", "worker", c.Name, "", true))
	check(s.GrantShared("admin", "first", "worker", c.Name, false))
	check(s.GrantShared("admin", "first", "worker", c.Name, true))
	read("")
	check(s.SaveShared("owner", SharedChange{Name: c.Name, Revision: metadata().Revision, Clear: true}))
	items, err := s.SharedSecrets("")
	check(err)
	if len(items) != 0 {
		t.Fatal("shared variable remains")
	}
}

func TestEnvironmentSecretsBatch(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, env := range []string{"lab", "other"} {
		_, err = s.CreateEnvironment("owner", env, env)
		check(err)
	}
	check(s.ConfigureApp("owner", "lab", "one", Config{Kind: "process"}, true))
	check(s.ConfigureApp("owner", "lab", "two", Config{Kind: "process"}, true))
	check(s.ConfigureApp("owner", "lab", "web", Config{Kind: "static"}, true))
	check(s.ConfigureApp("owner", "other", "one", Config{Kind: "process"}, true))

	fileTrue := true
	fileFalse := false
	check(s.SaveSecret("owner", "lab", "one", "Z_VAR", "vz", false, &fileFalse))
	check(s.SaveSecret("owner", "lab", "one", "A_FILE", "va", false, &fileTrue))
	check(s.SaveSecret("owner", "other", "one", "OTHER_SECRET", "vo", false, &fileTrue))

	check(s.SaveShared("owner", SharedChange{Name: "M_SHARED_FILE", Value: "msf", File: &fileTrue, Environments: []string{"lab", "other"}}))
	check(s.SaveShared("owner", SharedChange{Name: "B_SHARED_ENV", Value: "bse", File: &fileFalse, Environments: []string{"lab"}}))
	check(s.GrantShared("owner", "lab", "one", "M_SHARED_FILE", false))
	check(s.GrantShared("owner", "lab", "one", "B_SHARED_ENV", false))
	check(s.GrantShared("owner", "other", "one", "M_SHARED_FILE", false))

	names, err := s.EnvironmentSecretNames("lab")
	check(err)
	if len(names) != 1 || len(names["one"]) != 2 || names["one"][0] != "A_FILE" || names["one"][1] != "Z_VAR" {
		t.Fatalf("EnvironmentSecretNames(lab) = %#v", names)
	}
	if _, ok := names["two"]; ok {
		t.Fatal("app without secrets unexpectedly present")
	}

	files, err := s.EnvironmentFileVariables("lab")
	check(err)
	if len(files) != 1 || len(files["one"]) != 2 || files["one"][0] != "A_FILE" || files["one"][1] != "M_SHARED_FILE" {
		t.Fatalf("EnvironmentFileVariables(lab) = %#v", files)
	}
	if _, ok := files["two"]; ok {
		t.Fatal("app without file variables unexpectedly present")
	}

	for _, key := range []string{"one", "two"} {
		singleNames, err := s.SecretNames("lab", key)
		check(err)
		gotNames := names[key]
		if gotNames == nil {
			gotNames = []string{}
		}
		if len(gotNames) != len(singleNames) {
			t.Fatalf("%s secret names mismatch: %v vs %v", key, gotNames, singleNames)
		}
		singleFiles, err := s.FileVariables("lab", key)
		check(err)
		gotFiles := files[key]
		if gotFiles == nil {
			gotFiles = []string{}
		}
		if len(gotFiles) != len(singleFiles) {
			t.Fatalf("%s file variables mismatch: %v vs %v", key, gotFiles, singleFiles)
		}
	}
}
