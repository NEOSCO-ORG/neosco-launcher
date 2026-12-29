package traffic

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestPolicyRevisionsAndRollback(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "api", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	save := func(actor, env, app, raw string) View {
		t.Helper()
		cur, err := e.Edit(actor, Input{Action: "inspect", Environment: env, App: app})
		if err != nil {
			t.Fatal(err)
		}
		var patch Patch
		if err = json.Unmarshal([]byte(raw), &patch); err != nil {
			t.Fatal(err)
		}
		view, err := e.Edit(actor, Input{Action: "save", Environment: env, App: app, Settings: patch, Revision: cur.Revision})
		if err != nil {
			t.Fatal(err)
		}
		return view
	}

	// v1: detect mode with perMinute=100
	v1 := save("alice", "lab", "api", `{"waf":"detect","perMinute":100}`)
	// v2: stricter WAF block mode with perMinute=20
	v2 := save("bob", "lab", "api", `{"waf":"block","perMinute":20}`)

	list, err := e.Revisions("lab", "api")
	if err != nil {
		t.Fatal(err)
	}
	if list.Scope != "lab/api" || list.Revision != v2.Revision || len(list.Revisions) != 2 {
		t.Fatalf("unexpected revision list: %#v", list)
	}
	if list.Revisions[0].Version != 2 || list.Revisions[0].Actor != "bob" || list.Revisions[0].Action != "save" || len(list.Revisions[0].Diff) != 2 {
		t.Fatalf("unexpected v2 entry: %#v", list.Revisions[0])
	}
	if list.Revisions[1].Version != 1 || !list.Revisions[1].Diff[0].BeforeInherited || list.Revisions[1].Diff[0].AfterInherited {
		t.Fatalf("unexpected v1 entry: %#v", list.Revisions[1])
	}

	// Preview rollback from v2 (block, 20) -> v1 (detect, 100) must warn about weaker protections.
	preview, err := e.Rollback("alice", RollbackInput{
		Action:      "preview",
		Environment: "lab",
		App:         "api",
		Version:     1,
		Revision:    v2.Revision,
	})
	if err != nil {
		t.Fatal(err)
	}
	if preview.View.Warning == "" {
		t.Fatalf("expected weaker-protection warning on rollback preview, got %#v", preview.View)
	}
	if preview.View.Revision != v2.Revision || len(preview.Diff) != 2 || preview.Applied != nil {
		t.Fatalf("unexpected rollback preview: %#v", preview)
	}
	// Preview must not mutate active policy.
	if e.lookup("lab", "api").WAF != "block" {
		t.Fatal("preview mutated active policy")
	}

	// Stale revision hash must be rejected with ErrRevision.
	if _, err = e.Rollback("alice", RollbackInput{
		Action:      "apply",
		Environment: "lab",
		App:         "api",
		Version:     1,
		Revision:    v1.Revision,
	}); !errors.Is(err, ErrRevision) {
		t.Fatalf("expected ErrRevision, got %v", err)
	}

	if _, err = e.Rollback("alice", RollbackInput{Action: "apply", Environment: "lab", App: "api", Version: 2, Revision: v2.Revision}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("identical rollback: %v", err)
	}
	// Apply rollback creates v3, updates e.layers, clears e.cache.
	applied, err := e.Rollback("alice", RollbackInput{
		Action:      "apply",
		Environment: "lab",
		App:         "api",
		Version:     1,
		Revision:    v2.Revision,
	})
	if err != nil {
		t.Fatal(err)
	}
	if applied.Applied == nil || applied.Applied.Version != 3 || applied.Applied.Action != "rollback" || applied.Applied.RestoredFrom != 1 {
		t.Fatalf("unexpected applied revision: %#v", applied.Applied)
	}
	if e.lookup("lab", "api").WAF != "detect" || e.lookup("lab", "api").PerMinute != 100 {
		t.Fatalf("active policy not refreshed after rollback: %#v", e.lookup("lab", "api").Settings)
	}

	// Obsolete revision that is invalid against current parent layers cannot be rolled back.
	// Save a global revision that sets requireProxy=true with trusted=["10.0.0.1"], then another without trusted,
	// or inject an obsolete invalid revision and verify rollback rejects it with ErrPolicy.
	if err = db.SavePolicy("owner", "*", `{"trusted":["10.0.0.1"],"requireProxy":true}`); err != nil {
		t.Fatal(err)
	}
	if err = db.SavePolicy("owner", "*", `{"trusted":[]}`); err != nil {
		t.Fatal(err)
	}
	if err = e.Reload(); err != nil {
		t.Fatal(err)
	}
	// Save a corrupt revision directly in DB to simulate an obsolete/incompatible revision.
	if _, err = db.SavePolicyRevision("owner", "*", `{"requireProxy":true,"trusted":[]}`, "save", 0); err != nil {
		t.Fatal(err)
	}
	if err = db.SavePolicy("owner", "*", `{}`); err != nil {
		t.Fatal(err)
	}
	if err = e.Reload(); err != nil {
		t.Fatal(err)
	}
	curGlobal, err := e.Edit("owner", Input{Action: "inspect"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.Rollback("owner", RollbackInput{
		Action:   "apply",
		Version:  3,
		Revision: curGlobal.Revision,
	}); !errors.Is(err, ErrPolicy) {
		t.Fatalf("expected ErrPolicy when rolling back to invalid revision, got %v", err)
	}

	// Missing revision returns state.ErrMissing.
	if _, err = e.Rollback("owner", RollbackInput{
		Action:   "preview",
		Version:  999,
		Revision: curGlobal.Revision,
	}); !errors.Is(err, state.ErrMissing) {
		t.Fatalf("expected ErrMissing, got %v", err)
	}
}
