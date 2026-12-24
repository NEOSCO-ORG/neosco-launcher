package traffic

import (
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestBanScopeExpiryAndRecovery(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"one", "two"} {
		if err = db.ConfigureApp("owner", "lab", key, state.Config{Kind: "static"}, true); err != nil {
			t.Fatal(err)
		}
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	admin := state.Identity{Username: "owner", Roles: map[string]string{"lab": "admin"}}
	wrong := state.Identity{Username: "other", Roles: map[string]string{"other": "admin", "lab": "operator"}}
	ip := netip.MustParseAddr("192.0.2.1")
	now := time.Now()
	check := func(app string, trigger bool, want bool) {
		t.Helper()
		path := "/"
		if trigger {
			path = "/?q=%3Cscript%3E"
		}
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "192.0.2.1:100"
		w := httptest.NewRecorder()
		if allowedRequest(e, w, r, "lab", app, "") != want {
			t.Fatal("unexpected admission decision", w.Code)
		}
	}
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"waf":"detect"}`); err != nil {
		t.Fatal(err)
	}
	e, err = New(db)
	if err != nil {
		t.Fatal(err)
	}
	for range 12 {
		check("one", true, true)
	}
	active, bursts := e.SecuritySignals(time.Now())
	if len(active) != 0 || !bursts["lab/one"] {
		t.Fatal("detect mode triggered ban or missed burst")
	}
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"waf":"block","banMinutes":2}`); err != nil {
		t.Fatal(err)
	}
	e, err = New(db)
	if err != nil {
		t.Fatal(err)
	}
	check("one", true, false)
	check("one", false, false)
	check("two", false, true)
	active, _ = e.SecuritySignals(now)
	if !active["lab/one"] || len(e.Blocklist(wrong, now)) != 0 {
		t.Fatal("incorrect ban scope")
	}
	e, err = New(db)
	if err != nil {
		t.Fatal(err)
	}
	check("one", false, false)
	list := e.Blocklist(admin, now)
	if len(list) != 1 || list[0].Level != 1 {
		t.Fatal(list)
	}
	expiry := time.Unix(list[0].Expires, 0)
	if len(e.Blocklist(admin, expiry)) != 0 {
		t.Fatal("expiry")
	}
	p := e.lookup("lab", "one")
	if e.strike("lab", "one", ip, p, expiry) != "temporary ban started" {
		t.Fatal("second ban")
	}
	next := e.Blocklist(admin, expiry)
	if len(next) != 1 || next[0].Level != 2 || next[0].Expires != expiry.Add(4*time.Minute).Unix() {
		t.Fatal("escalation")
	}
	if e.Unban(wrong, next[0].ID, expiry) != state.ErrMissing || e.Unban(admin, list[0].ID, expiry) != state.ErrMissing {
		t.Fatal("unauthorized or stale unban")
	}
	if err = e.Unban(admin, next[0].ID, expiry); err != nil {
		t.Fatal(err)
	}
	check("one", false, true)
	records, err := db.Audit()
	if err != nil || records[0].Action != "traffic.unban" {
		t.Fatal("missing audit")
	}
}

func TestReloadAndAdmissionConcurrentRace(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "one", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"waf":"block","banMinutes":2}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			if err := e.Reload(); err != nil {
				t.Errorf("reload failed: %v", err)
				return
			}
		}
	}()
	for range 40 {
		r := httptest.NewRequest("GET", "/?q=%3Cscript%3E", nil)
		r.RemoteAddr = "192.0.2.5:100"
		w := httptest.NewRecorder()
		_ = allowedRequest(e, w, r, "lab", "one", "")
	}
	<-done
}
