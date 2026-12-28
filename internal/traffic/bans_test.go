package traffic

import (
	"fmt"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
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

func TestConcurrentFlushBansWinsOverInFlightStrike(t *testing.T) {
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
	p := e.lookup("lab", "one")
	ip := netip.MustParseAddr("192.0.2.70")
	now := time.Now()

	entered := make(chan struct{})
	release := make(chan struct{})
	e.bans.mu.Lock()
	e.bans.afterDBBan = func(state.Ban) {
		close(entered)
		<-release
	}
	e.bans.mu.Unlock()

	outcomeCh := make(chan string, 1)
	go func() {
		outcomeCh <- e.strike("lab", "one", ip, p, now)
	}()

	<-entered
	// FlushBans runs while strikeWithLimit is paused after e.db.Ban (outside b.mu).
	if _, err := e.FlushBans(admin, "lab", "one", "", now); err != nil {
		t.Fatalf("FlushBans failed: %v", err)
	}
	close(release)

	if outcome := <-outcomeCh; outcome != "" {
		t.Fatalf("expected superseded strike to return empty outcome, got %q", outcome)
	}
	if left, _ := e.checkBan(p, "lab", "one", ip, now); left != 0 {
		t.Fatalf("expected IP to remain unbanned after FlushBans, got left=%d", left)
	}
	if list := e.Blocklist(admin, now); len(list) != 0 {
		t.Fatalf("expected empty blocklist after FlushBans, got %+v", list)
	}
	e.bans.mu.RLock()
	if count := e.bans.appCounts["lab/one"]; count != 0 {
		e.bans.mu.RUnlock()
		t.Fatalf("expected appCounts=0, got %d", count)
	}
	if len(e.bans.pending) != 0 || len(e.bans.globalExpiry) != 0 {
		e.bans.mu.RUnlock()
		t.Fatalf("expected empty pending and globalExpiry")
	}
	e.bans.mu.RUnlock()
}

func TestConcurrentUnbanWinsOverInFlightStrike(t *testing.T) {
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
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":2,"waf":"block"}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	admin := state.Identity{Username: "owner", Roles: map[string]string{"lab": "admin"}}
	p := e.lookup("lab", "one")
	ip := netip.MustParseAddr("192.0.2.71")
	now := time.Now()

	if out := e.strike("lab", "one", ip, p, now); out != "temporary ban started" {
		t.Fatalf("initial ban failed: %q", out)
	}
	list := e.Blocklist(admin, now)
	if len(list) != 1 {
		t.Fatalf("expected 1 ban, got %+v", list)
	}
	initialID := list[0].ID
	expiry := time.Unix(list[0].Expires, 0)

	unbanEntered := make(chan struct{})
	unbanRelease := make(chan struct{})
	banEntered := make(chan struct{})
	banRelease := make(chan struct{})

	e.bans.mu.Lock()
	e.bans.afterDBUnban = func(state.Ban) {
		close(unbanEntered)
		<-unbanRelease
	}
	e.bans.afterDBBan = func(state.Ban) {
		close(banEntered)
		<-banRelease
	}
	e.bans.mu.Unlock()

	unbanErrCh := make(chan error, 1)
	go func() {
		unbanErrCh <- e.Unban(admin, initialID, now)
	}()
	<-unbanEntered

	strikeOutcomeCh := make(chan string, 1)
	go func() {
		strikeOutcomeCh <- e.strike("lab", "one", ip, p, expiry)
	}()
	<-banEntered

	// Complete Unban first so it increments the key generation before strike commits.
	close(unbanRelease)
	if err := <-unbanErrCh; err != nil {
		t.Fatalf("Unban failed: %v", err)
	}
	close(banRelease)
	if out := <-strikeOutcomeCh; out != "" {
		t.Fatalf("expected superseded strike to return empty outcome, got %q", out)
	}
	if left, _ := e.checkBan(p, "lab", "one", ip, expiry); left != 0 {
		t.Fatalf("expected Unban to win over in-flight strike, got left=%d", left)
	}
	if got := e.Blocklist(admin, expiry); len(got) != 0 {
		t.Fatalf("expected empty blocklist, got %+v", got)
	}
}

func TestConcurrentManualBanWinsOverInFlightStrike(t *testing.T) {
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
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":5,"waf":"block"}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	admin := state.Identity{Username: "owner", Roles: map[string]string{"lab": "admin"}}
	p := e.lookup("lab", "one")
	ip := netip.MustParseAddr("192.0.2.72")
	now := time.Now()

	entered := make(chan struct{})
	release := make(chan struct{})
	e.bans.mu.Lock()
	e.bans.afterDBBan = func(state.Ban) {
		close(entered)
		<-release
	}
	e.bans.mu.Unlock()

	outcomeCh := make(chan string, 1)
	go func() {
		outcomeCh <- e.strike("lab", "one", ip, p, now)
	}()
	<-entered

	manual, err := e.CreateManualBan(admin, "lab", "one", ip.String(), 30, "Manual override", now)
	if err != nil {
		t.Fatalf("CreateManualBan failed: %v", err)
	}
	close(release)

	if out := <-outcomeCh; out != "" {
		t.Fatalf("expected auto strike superseded by manual ban, got %q", out)
	}
	list := e.Blocklist(admin, now)
	if len(list) != 1 || list[0].ID != manual.ID || list[0].Source != "manual" {
		t.Fatalf("expected manual ban to win, got %+v", list)
	}
	e.bans.mu.RLock()
	if count := e.bans.appCounts["lab/one"]; count != 1 {
		e.bans.mu.RUnlock()
		t.Fatalf("expected appCounts=1, got %d", count)
	}
	e.bans.mu.RUnlock()
}

func TestDuplicateConcurrentStrikesDeduplicatedByPending(t *testing.T) {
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
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":5,"waf":"block"}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	admin := state.Identity{Username: "owner", Roles: map[string]string{"lab": "admin"}}
	p := e.lookup("lab", "one")
	ip := netip.MustParseAddr("192.0.2.73")
	now := time.Now()

	entered := make(chan struct{})
	release := make(chan struct{})
	var dbBanCalls atomic.Int32
	e.bans.mu.Lock()
	e.bans.beforeDBBan = func(state.Ban) {
		if dbBanCalls.Add(1) == 1 {
			close(entered)
			<-release
		}
	}
	e.bans.mu.Unlock()

	firstOutcome := make(chan string, 1)
	go func() {
		firstOutcome <- e.strike("lab", "one", ip, p, now)
	}()
	<-entered

	// Concurrent duplicate strikes for the same key must return immediately without extra DB writes.
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out := e.strike("lab", "one", ip, p, now); out != "" {
				t.Errorf("expected duplicate concurrent strike to return empty, got %q", out)
			}
		}()
	}
	wg.Wait()
	close(release)

	if out := <-firstOutcome; out != "temporary ban started" {
		t.Fatalf("expected first strike to start ban, got %q", out)
	}
	if calls := dbBanCalls.Load(); calls != 1 {
		t.Fatalf("expected exactly 1 DB ban commit, got %d", calls)
	}
	if list := e.Blocklist(admin, now); len(list) != 1 {
		t.Fatalf("expected 1 active ban, got %+v", list)
	}
	e.bans.mu.RLock()
	if count := e.bans.appCounts["lab/one"]; count != 1 {
		e.bans.mu.RUnlock()
		t.Fatalf("expected appCounts=1, got %d", count)
	}
	e.bans.mu.RUnlock()
}

func TestHeapReapingFreesCapacityImmediatelyOnExpiry(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	for _, app := range []string{"one", "two"} {
		if err = db.ConfigureApp("owner", "lab", app, state.Config{Kind: "static"}, true); err != nil {
			t.Fatal(err)
		}
	}
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":1,"waf":"block"}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	e.SetAppBanCap(3)
	admin := state.Identity{Username: "owner", Roles: map[string]string{"lab": "admin"}}
	now := time.Now().Truncate(time.Second)

	// Insert 3 bans with staggered expiry: +1m, +2m, +3m (inserted out of order to exercise heap).
	if out := e.strikeWithLimit("lab", "one", netip.MustParseAddr("192.0.2.13"), 1, 3, now); out != "temporary ban started" {
		t.Fatalf("ban +3m: %q", out)
	}
	if out := e.strikeWithLimit("lab", "one", netip.MustParseAddr("192.0.2.11"), 1, 1, now); out != "temporary ban started" {
		t.Fatalf("ban +1m: %q", out)
	}
	if out := e.strikeWithLimit("lab", "one", netip.MustParseAddr("192.0.2.12"), 1, 2, now); out != "temporary ban started" {
		t.Fatalf("ban +2m: %q", out)
	}

	// At +30s, none have expired: circuit breaker must be open.
	if out := e.strikeWithLimit("lab", "one", netip.MustParseAddr("192.0.2.14"), 1, 2, now.Add(30*time.Second)); out != "ban circuit breaker open" {
		t.Fatalf("expected circuit breaker open at +30s, got %q", out)
	}

	// At +1m, exactly the earliest ban (192.0.2.11) expires and frees 1 slot immediately.
	at1m := now.Add(1 * time.Minute)
	if out := e.strikeWithLimit("lab", "one", netip.MustParseAddr("192.0.2.14"), 1, 5, at1m); out != "temporary ban started" {
		t.Fatalf("expected immediate capacity after earliest expiry, got %q", out)
	}
	// Now cap is full again (192.0.2.12, 192.0.2.13, 192.0.2.14).
	if out := e.strikeWithLimit("lab", "one", netip.MustParseAddr("192.0.2.15"), 1, 5, at1m); out != "ban circuit breaker open" {
		t.Fatalf("expected circuit breaker open again after filling freed slot, got %q", out)
	}

	// Add a ban on app two expiring at +2m, then call BanCircuitBreakers at +2m to exercise global heap reaping.
	if out := e.strikeWithLimit("lab", "two", netip.MustParseAddr("192.0.2.21"), 1, 1, at1m); out != "temporary ban started" {
		t.Fatalf("app two ban: %q", out)
	}
	at2m := now.Add(2 * time.Minute)
	breakers := e.BanCircuitBreakers(at2m)
	if breakers["lab/one"] {
		t.Fatalf("expected lab/one circuit breaker to clear after +2m expiry, got %+v", breakers)
	}

	list := e.Blocklist(admin, at2m)
	if len(list) != 2 {
		t.Fatalf("expected 2 remaining active bans (192.0.2.13 and 192.0.2.14), got %+v", list)
	}
	e.bans.mu.RLock()
	if len(e.bans.globalExpiry) != len(e.bans.active) || len(e.bans.expiryItems) != len(e.bans.active) {
		e.bans.mu.RUnlock()
		t.Fatalf("heap/map size mismatch: active=%d globalHeap=%d items=%d", len(e.bans.active), len(e.bans.globalExpiry), len(e.bans.expiryItems))
	}
	e.bans.mu.RUnlock()
}

func BenchmarkBanTrippedAppStrikeWith10kGlobalBans(b *testing.B) {
	db, err := state.Open(filepath.Join(b.TempDir(), "state"), "")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		b.Fatal(err)
	}
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":10,"waf":"block"}`); err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	expires := now.Add(30 * time.Minute).Unix()
	for appIdx := range 20 {
		app := fmt.Sprintf("app-%02d", appIdx)
		if err := db.ConfigureApp("owner", "lab", app, state.Config{Kind: "static"}, true); err != nil {
			b.Fatal(err)
		}
		for i := range defaultAppBanCap {
			ip := netip.AddrFrom4([4]byte{10, byte(appIdx), byte(i >> 8), byte(i)})
			if err := db.Ban(state.Ban{
				ID:          fmt.Sprintf("ban-%02d-%03d", appIdx, i),
				Environment: "lab",
				App:         app,
				Address:     ip.String(),
				Level:       1,
				Expires:     expires + int64(i),
				Source:      "auto",
				Reason:      "WAF block",
			}); err != nil {
				b.Fatal(err)
			}
		}
	}
	e, err := New(db)
	if err != nil {
		b.Fatal(err)
	}
	pSibling := e.lookup("lab", "app-01")
	trippedIP := netip.MustParseAddr("198.51.100.1")
	healthyIP := netip.MustParseAddr("198.51.100.2")

	// Confirm app-00 is tripped before timing.
	if out := e.strikeWithLimit("lab", "app-00", trippedIP, 1, 10, now); out != "ban circuit breaker open" {
		b.Fatalf("expected circuit breaker open, got %q", out)
	}

	b.Run("Strike", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if out := e.strikeWithLimit("lab", "app-00", trippedIP, 1, 10, now); out != "ban circuit breaker open" {
				b.Fatalf("expected circuit breaker open, got %q", out)
			}
		}
	})

	b.Run("ConcurrentCheckBan", func(b *testing.B) {
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = e.strikeWithLimit("lab", "app-00", trippedIP, 1, 10, now)
				}
			}
		}()
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				_, _ = e.checkBan(pSibling, "lab", "app-01", healthyIP, now)
			}
		})
		b.StopTimer()
		close(stop)
		wg.Wait()
	})
}

func BenchmarkBanConcurrentPreThresholdStrikesDuringDBBan(b *testing.B) {
	db, err := state.Open(filepath.Join(b.TempDir(), "state"), "")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		b.Fatal(err)
	}
	for _, app := range []string{"app-attack", "app-healthy"} {
		if err = db.ConfigureApp("owner", "lab", app, state.Config{Kind: "static"}, true); err != nil {
			b.Fatal(err)
		}
	}
	if err = db.SavePolicy("owner", "lab", `{"banAfter":5,"banMinutes":10,"waf":"block"}`); err != nil {
		b.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		b.Fatal(err)
	}
	e.SetAppBanCap(100000)
	pHealthy := e.lookup("lab", "app-healthy")
	now := time.Now()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var seq uint32
		for {
			select {
			case <-stop:
				return
			default:
				n := seq
				seq++
				ip := netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)})
				_ = e.strikeWithLimit("lab", "app-attack", ip, 1, 10, now)
			}
		}
	}()

	var workerSeq atomic.Uint32
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		id := workerSeq.Add(1)
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(id)})
		for pb.Next() {
			_, _ = e.checkBan(pHealthy, "lab", "app-healthy", ip, now)
			_ = e.strikeWithLimit("lab", "app-healthy", ip, 1_000_000_000, 10, now)
		}
	})
	b.StopTimer()
	close(stop)
	wg.Wait()
}
