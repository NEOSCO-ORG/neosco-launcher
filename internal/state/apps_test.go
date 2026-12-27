package state

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestStoreApplication(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if _, err := s.CreateEnvironment("tester", "alpha", "Alpha"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEnvironment("tester", "beta", "Beta"); err != nil {
		t.Fatal(err)
	}

	// Missing environment and missing key in existing environment.
	if got, ok, err := s.Application("missing", "svc"); err != nil || ok || !reflect.DeepEqual(got, Application{}) {
		t.Fatalf("missing env: got=(%+v, %v, %v)", got, ok, err)
	}
	if got, ok, err := s.Application("alpha", "missing"); err != nil || ok || !reflect.DeepEqual(got, Application{}) {
		t.Fatalf("missing key: got=(%+v, %v, %v)", got, ok, err)
	}

	// Found app with default supervision and Desired JSON fields.
	desired := Config{
		Kind:      "process",
		Path:      "/usr/bin/example",
		Args:      []string{"--port", "{port}", "--mode=fast"},
		Probe:     "http",
		Health:    "/healthz",
		Variables: map[string]string{"APP_MODE": "prod", "LOG_LEVEL": "info"},
	}
	if err := s.ConfigureApp("tester", "alpha", "api", desired, true); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureApp("tester", "beta", "api", Config{Kind: "static", Path: "/srv/beta"}, true); err != nil {
		t.Fatal(err)
	}

	got, ok, err := s.Application("alpha", "api")
	if err != nil || !ok {
		t.Fatalf("expected alpha/api to be found: ok=%v err=%v", ok, err)
	}
	wantDefaultSup := Supervision{Failures: 3, Backoff: 10, Limit: 3}
	if got.Environment != "alpha" || got.Key != "api" || got.Supervision != wantDefaultSup || !reflect.DeepEqual(got.Desired, desired) || got.Active != nil || got.Resume != nil || got.Recovery != (Recovery{}) {
		t.Fatalf("unexpected default application: %+v", got)
	}

	// Populate DisplayName, Supervision, Active, Process, Recovery, and Resume JSON fields.
	if err := s.SetDisplayName("tester", "alpha", "api", "Alpha API"); err != nil {
		t.Fatal(err)
	}
	customSup := Supervision{
		Startup:       "always",
		StopSignal:    "TERM",
		StopSeconds:   15,
		MemoryMiB:     256,
		MemorySeconds: 30,
		MemoryRestart: true,
		Crash:         true,
		Unhealthy:     true,
		Failures:      4,
		Backoff:       12,
		Limit:         5,
	}
	if err := s.SetSupervision("tester", "alpha", "api", customSup); err != nil {
		t.Fatal(err)
	}
	activeCfg := desired
	activeCfg.Args = []string{"--port", "{port}", "--active"}
	proc := Process{PID: 4242, Started: 1700000000, Port: got.Port, Executable: "/usr/bin/example", Job: "job-1"}
	started := got
	started.Active = &activeCfg
	started.Process = proc
	if err := s.Transition("tester", started, "start"); err != nil {
		t.Fatal(err)
	}
	rec := Recovery{Attempts: 2, Due: 1700000120, Blocked: true}
	started.Recovery = rec
	if err := s.SaveRecovery(started, "retry-scheduled"); err != nil {
		t.Fatal(err)
	}
	// Pause populates resume_config from active.
	if err := s.SetPaused("tester", "alpha", true); err != nil {
		t.Fatal(err)
	}

	got, ok, err = s.Application("alpha", "api")
	if err != nil || !ok {
		t.Fatalf("expected populated alpha/api to be found: ok=%v err=%v", ok, err)
	}
	if got.DisplayName != "Alpha API" {
		t.Fatalf("displayName = %q, want Alpha API", got.DisplayName)
	}
	if got.Supervision != customSup {
		t.Fatalf("supervision = %+v, want %+v", got.Supervision, customSup)
	}
	if got.Recovery != rec {
		t.Fatalf("recovery = %+v, want %+v", got.Recovery, rec)
	}
	if !reflect.DeepEqual(got.Desired, desired) {
		t.Fatalf("desired = %+v, want %+v", got.Desired, desired)
	}
	if got.Active == nil || !reflect.DeepEqual(*got.Active, activeCfg) {
		t.Fatalf("active = %+v, want %+v", got.Active, activeCfg)
	}
	if got.Resume == nil || !reflect.DeepEqual(*got.Resume, activeCfg) {
		t.Fatalf("resume = %+v, want %+v", got.Resume, activeCfg)
	}
	if got.Process != proc {
		t.Fatalf("process = %+v, want %+v", got.Process, proc)
	}

	// Verify exact parity with Store.Applications across all rows.
	all, err := s.Applications("")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 applications, got %d", len(all))
	}
	for _, want := range all {
		single, found, err := s.Application(want.Environment, want.Key)
		if err != nil || !found {
			t.Fatalf("Application(%q, %q) failed: found=%v err=%v", want.Environment, want.Key, found, err)
		}
		if !reflect.DeepEqual(single, want) {
			t.Fatalf("Application(%q, %q) != Applications row:\ngot:  %+v\nwant: %+v", want.Environment, want.Key, single, want)
		}
	}
}
