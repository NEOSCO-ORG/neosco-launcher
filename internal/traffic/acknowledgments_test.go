package traffic

import (
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestIncidentAcknowledgmentsPersistenceAndAudit(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	// Reject query strings or invalid paths
	for _, bad := range []AckInput{
		{Environment: "", App: "site", Rule: "active-uri", Path: "/editor"},
		{Environment: "lab", App: "site", Rule: "active-uri", Path: "/editor?secret=1"},
		{Environment: "lab", App: "site", Rule: "active-uri", Path: "relative"},
		{Environment: "lab", App: "site", Rule: "", Path: "/editor"},
	} {
		if _, err := e.Acknowledge("op1", bad, time.Now()); err != ErrAck {
			t.Fatalf("expected ErrAck for %+v, got %v", bad, err)
		}
	}

	now := time.Now().Truncate(time.Millisecond)
	ack, err := e.Acknowledge("op1", AckInput{
		Environment: "lab",
		App:         "site",
		Rule:        "active-uri",
		Path:        "/editor/preview",
		Note:        "Reviewed false positive",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if ack.Actor != "op1" || ack.AcknowledgedAt != now.UnixMilli() {
		t.Fatalf("unexpected ack: %+v", ack)
	}

	// Reload engine from SQLite and verify persistence
	e2, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	op := state.Identity{Roles: map[string]string{"lab": "operator"}}
	viewer := state.Identity{Roles: map[string]string{"lab": "viewer"}}
	list := e2.Acknowledgments(op)
	if len(list) != 1 || list[0].Actor != "op1" || list[0].Rule != "active-uri" {
		t.Fatalf("expected persisted ack, got %+v", list)
	}
	if len(e2.Acknowledgments(viewer)) != 0 {
		t.Fatal("viewer must not see acknowledgments")
	}

	// Trigger a matching WAF event and confirm O(1) ack attachment in Events()
	e2.layers["*"] = `{"waf":"detect","threshold":3}`
	r := httptest.NewRequest("GET", "/editor/preview?x=javascript:void(0)", nil)
	w := httptest.NewRecorder()
	if !allowedRequest(e2, w, r, "lab", "site", "editor/preview") {
		t.Fatal("expected detect mode to allow")
	}
	evWin := e2.Events(op, "")
	if len(evWin.Events) != 1 || evWin.Events[0].Acknowledged == nil || evWin.Events[0].Acknowledged.Actor != "op1" {
		t.Fatalf("expected acknowledged event, got %+v", evWin.Events)
	}
	viewerWin := e2.Events(viewer, "")
	if len(viewerWin.Events) != 0 || viewerWin.Counts["detected"] != 1 {
		t.Fatalf("viewer should only receive counts, got %+v", viewerWin)
	}

	// Clear acknowledgment and check audit log
	if err := e2.Unacknowledge("op1", AckInput{
		Environment: "lab",
		App:         "site",
		Rule:        "active-uri",
		Path:        "/editor/preview",
	}); err != nil {
		t.Fatal(err)
	}
	if len(e2.Acknowledgments(op)) != 0 {
		t.Fatal("expected ack cleared")
	}
	audit, err := db.Audit()
	if err != nil {
		t.Fatal(err)
	}
	var sawAck, sawUnack bool
	for _, entry := range audit {
		if entry.Action == "traffic.acknowledge" && entry.Actor == "op1" {
			sawAck = true
		}
		if entry.Action == "traffic.unacknowledge" && entry.Actor == "op1" {
			sawUnack = true
		}
	}
	if !sawAck || !sawUnack {
		t.Fatalf("expected traffic.acknowledge and traffic.unacknowledge in audit log, got %+v", audit)
	}
}
