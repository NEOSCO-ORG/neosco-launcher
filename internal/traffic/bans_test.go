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

func TestBanAttributionWAFAwareEnforcementAndManualBans(t *testing.T) {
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
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":10,"waf":"block"}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	admin := state.Identity{Username: "owner", Roles: map[string]string{"lab": "admin"}}

	// Trigger WAF ban.
	r := httptest.NewRequest("GET", "/?q=%3Cscript%3E", nil)
	r.RemoteAddr = "192.0.2.40:100"
	w := httptest.NewRecorder()
	if allowedRequest(e, w, r, "lab", "one", "") {
		t.Fatal("expected WAF block")
	}

	// Verify attribution persisted across restart.
	e, err = New(db)
	if err != nil {
		t.Fatal(err)
	}
	list := e.Blocklist(admin, time.Now())
	if len(list) != 1 {
		t.Fatalf("expected 1 ban, got %+v", list)
	}
	if list[0].Source != "auto" || list[0].RuleID == "" || list[0].Score < 5 || list[0].Reason == "" {
		t.Fatalf("expected attributed auto ban, got %+v", list[0])
	}

	// Also add a manual ban on another IP.
	manual, err := e.CreateManualBan(admin, "lab", "one", "192.0.2.41", 15, "Active abuse", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if manual.Source != "manual" || manual.Actor != "owner" || manual.Reason != "Active abuse" {
		t.Fatalf("unexpected manual ban: %+v", manual)
	}

	send := func(ip string) (bool, int) {
		req := httptest.NewRequest("GET", "/health", nil)
		req.RemoteAddr = ip + ":1234"
		rec := httptest.NewRecorder()
		return allowedRequest(e, rec, req, "lab", "one", "health"), rec.Code
	}

	// Under waf=block, both auto and manual bans block.
	if ok, code := send("192.0.2.40"); ok || code != 403 {
		t.Fatalf("auto ban should block in waf=block mode, got ok=%v code=%d", ok, code)
	}
	if ok, code := send("192.0.2.41"); ok || code != 403 {
		t.Fatalf("manual ban should block in waf=block mode, got ok=%v code=%d", ok, code)
	}

	// Switch WAF to detect: auto ban stops blocking and logs detect-only; manual ban keeps blocking.
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":10,"waf":"detect"}`); err != nil {
		t.Fatal(err)
	}
	if err = e.Reload(); err != nil {
		t.Fatal(err)
	}
	if ok, code := send("192.0.2.40"); !ok || code != 200 {
		t.Fatalf("auto ban should stop blocking in waf=detect mode, got ok=%v code=%d", ok, code)
	}
	if ok, code := send("192.0.2.41"); ok || code != 403 {
		t.Fatalf("manual ban must keep blocking in waf=detect mode, got ok=%v code=%d", ok, code)
	}
	win := e.Events(admin, "")
	foundDetect := false
	for _, ev := range win.Events {
		if ev.Stage == "blocklist" && ev.Action == "detected" && ev.Reason == "temporary ban detect" {
			foundDetect = true
			break
		}
	}
	if !foundDetect {
		t.Fatalf("expected detect-only blocklist event in waf=detect mode, got %+v", win.Events)
	}

	// Switch WAF to off: auto ban stops blocking; manual ban keeps blocking.
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":10,"waf":"off"}`); err != nil {
		t.Fatal(err)
	}
	if err = e.Reload(); err != nil {
		t.Fatal(err)
	}
	if ok, code := send("192.0.2.40"); !ok || code != 200 {
		t.Fatalf("auto ban should stop blocking in waf=off mode, got ok=%v code=%d", ok, code)
	}
	if ok, code := send("192.0.2.41"); ok || code != 403 {
		t.Fatalf("manual ban must keep blocking in waf=off mode, got ok=%v code=%d", ok, code)
	}

	// Switch WAF back to block with banAfter=0: auto ban stops blocking; manual ban keeps blocking.
	if err = db.SavePolicy("owner", "lab", `{"banAfter":0,"banMinutes":10,"waf":"block"}`); err != nil {
		t.Fatal(err)
	}
	if err = e.Reload(); err != nil {
		t.Fatal(err)
	}
	if ok, code := send("192.0.2.40"); !ok || code != 200 {
		t.Fatalf("auto ban should stop blocking when banAfter=0, got ok=%v code=%d", ok, code)
	}
	if ok, code := send("192.0.2.41"); ok || code != 403 {
		t.Fatalf("manual ban must keep blocking when banAfter=0, got ok=%v code=%d", ok, code)
	}
}

func TestScopedBanExempt(t *testing.T) {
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
	// Global, env, and app scopes all accept banExempt; alwaysAllow remains global-only.
	if _, _, err = merge(defaults(), "lab", `{"alwaysAllow":["192.0.2.0/24"]}`); err != ErrPolicy {
		t.Fatalf("expected alwaysAllow to remain global-only, got %v", err)
	}
	if _, _, err = merge(defaults(), "lab", `{"banExempt":["192.0.2.0/24"]}`); err != nil {
		t.Fatalf("expected env-scoped banExempt to succeed, got %v", err)
	}
	if _, _, err = merge(defaults(), "lab/one", `{"banExempt":["192.0.2.0/24"]}`); err != nil {
		t.Fatalf("expected app-scoped banExempt to succeed, got %v", err)
	}

	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":10,"waf":"block","perMinute":2}`); err != nil {
		t.Fatal(err)
	}
	if err = db.SavePolicy("owner", "lab/one", `{"banExempt":["192.0.2.0/24"]}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	admin := state.Identity{Username: "owner", Roles: map[string]string{"lab": "admin"}}

	// Exempt IP on lab/one still gets blocked by WAF, but never accumulates a ban.
	r1 := httptest.NewRequest("GET", "/?q=%3Cscript%3E", nil)
	r1.RemoteAddr = "192.0.2.55:100"
	w1 := httptest.NewRecorder()
	if allowedRequest(e, w1, r1, "lab", "one", "") || w1.Code != 403 {
		t.Fatalf("expected WAF 403 for banExempt IP, got %d", w1.Code)
	}
	if list := e.Blocklist(admin, time.Now()); len(list) != 0 {
		t.Fatalf("banExempt IP must not create automatic ban, got %+v", list)
	}

	// Clean request from exempt IP succeeds on lab/one, and rate limit (perMinute=2) still enforces!
	r2 := httptest.NewRequest("GET", "/", nil)
	r2.RemoteAddr = "192.0.2.55:101"
	w2 := httptest.NewRecorder()
	if !allowedRequest(e, w2, r2, "lab", "one", "") {
		t.Fatalf("expected clean request from banExempt IP to pass, got %d", w2.Code)
	}
	r3 := httptest.NewRequest("GET", "/", nil)
	r3.RemoteAddr = "192.0.2.55:102"
	w3 := httptest.NewRecorder()
	if allowedRequest(e, w3, r3, "lab", "one", "") || w3.Code != 429 {
		t.Fatalf("expected rate limit 429 for banExempt IP, got %d", w3.Code)
	}

	// Another IP in the same 192.0.2.0/24 CIDR on lab/two (where banExempt is not set) DOES get auto-banned.
	r4 := httptest.NewRequest("GET", "/?q=%3Cscript%3E", nil)
	r4.RemoteAddr = "192.0.2.56:103"
	w4 := httptest.NewRecorder()
	if allowedRequest(e, w4, r4, "lab", "two", "") || w4.Code != 403 {
		t.Fatalf("expected WAF block on lab/two, got %d", w4.Code)
	}
	if list := e.Blocklist(admin, time.Now()); len(list) != 1 || list[0].App != "two" {
		t.Fatalf("expected ban on lab/two, got %+v", list)
	}
}

func TestPerAppCapCircuitBreakerAndHistorySeparation(t *testing.T) {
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
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":2,"waf":"block"}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	e.SetAppBanCap(2)
	admin := state.Identity{Username: "owner", Roles: map[string]string{"lab": "admin"}}
	p := e.lookup("lab", "one")
	now := time.Now()

	// Fill lab/one's cap of 2 active bans.
	if out := e.strike("lab", "one", netip.MustParseAddr("192.0.2.1"), p, now); out != "temporary ban started" {
		t.Fatalf("ban 1: %q", out)
	}
	if out := e.strike("lab", "one", netip.MustParseAddr("192.0.2.2"), p, now); out != "temporary ban started" {
		t.Fatalf("ban 2: %q", out)
	}
	// Circuit breaker is now open for lab/one; 3rd IP is paused.
	if out := e.strike("lab", "one", netip.MustParseAddr("192.0.2.3"), p, now); out != "ban circuit breaker open" {
		t.Fatalf("expected circuit breaker open, got %q", out)
	}
	breakers := e.BanCircuitBreakers(now)
	if !breakers["lab/one"] || breakers["lab/two"] {
		t.Fatalf("unexpected circuit breakers: %+v", breakers)
	}
	// Sibling app lab/two can still record new automatic bans.
	p2 := e.lookup("lab", "two")
	if out := e.strike("lab", "two", netip.MustParseAddr("192.0.2.9"), p2, now); out != "temporary ban started" {
		t.Fatalf("sibling app should still ban, got %q", out)
	}

	// After the 2 bans on lab/one expire (3 minutes later), they move to 24h history and free active capacity!
	later := now.Add(3 * time.Minute)
	breakers = e.BanCircuitBreakers(later)
	if breakers["lab/one"] {
		t.Fatalf("expired bans should clear circuit breaker: %+v", breakers)
	}
	// Re-offending IP 192.0.2.1 escalates to level 2 using 24h history!
	if out := e.strike("lab", "one", netip.MustParseAddr("192.0.2.1"), p, later); out != "temporary ban started" {
		t.Fatalf("expected escalated ban after expiry, got %q", out)
	}
	list := e.Blocklist(admin, later)
	if len(list) != 1 || list[0].Address != "192.0.2.1" || list[0].Level != 2 {
		t.Fatalf("expected level 2 escalated ban, got %+v", list)
	}
}
