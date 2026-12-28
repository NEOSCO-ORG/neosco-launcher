package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestTrafficBansBulkFlushManualAndRBAC(t *testing.T) {
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	request(t, s, "environments", `{"name":"Prod","key":"prod"}`, owner, csrf, 201)
	if err = s.db.ConfigureApp("owner", "lab", "api", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.db.ConfigureApp("owner", "lab", "web", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.db.ConfigureApp("owner", "prod", "shop", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.db.SavePolicy("owner", "*", `{"banAfter":1,"banMinutes":10,"waf":"block"}`); err != nil {
		t.Fatal(err)
	}
	if err = h.Traffic.Reload(); err != nil {
		t.Fatal(err)
	}

	// Create a lab-only admin to test RBAC isolation.
	labPass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"labadmin","password":%q,"create":true,"roles":{"lab":"admin"}}`, labPass), owner, csrf, 204)
	labCookie, labCSRF := signIn(t, s, "labadmin", labPass, "")

	// Manual ban validation errors (400).
	request(t, s, "traffic/bans", `{"action":"ban","environment":"lab","app":"api","address":"192.0.2.10","minutes":0,"reason":"bad ttl"}`, owner, csrf, 400)
	request(t, s, "traffic/bans", `{"action":"ban","environment":"lab","app":"api","address":"192.0.2.10","minutes":1441,"reason":"bad ttl"}`, owner, csrf, 400)
	request(t, s, "traffic/bans", `{"action":"ban","environment":"lab","app":"api","address":"192.0.2.10","minutes":10,"reason":"   "}`, owner, csrf, 400)
	request(t, s, "traffic/bans", `{"action":"ban","environment":"lab","app":"api","address":"not-an-ip","minutes":10,"reason":"bad ip"}`, owner, csrf, 400)

	// RBAC: labadmin cannot create manual ban in prod (403).
	request(t, s, "traffic/bans", `{"action":"ban","environment":"prod","app":"shop","address":"192.0.2.10","minutes":10,"reason":"unauthorized"}`, labCookie, labCSRF, 403)

	// Create manual bans in lab/api and prod/shop.
	res := request(t, s, "traffic/bans", `{"action":"ban","environment":"lab","app":"api","address":"192.0.2.10","minutes":30,"reason":"Manual block"}`, labCookie, labCSRF, 200)
	var manualLab state.Ban
	if err = json.Unmarshal(res.Body.Bytes(), &manualLab); err != nil {
		t.Fatal(err)
	}
	if manualLab.Source != "manual" || manualLab.Actor != "labadmin" || manualLab.Reason != "Manual block" {
		t.Fatalf("unexpected manual ban response: %+v", manualLab)
	}
	resProd := request(t, s, "traffic/bans", `{"action":"ban","environment":"prod","app":"shop","address":"192.0.2.20","minutes":30,"reason":"Prod block"}`, owner, csrf, 200)
	var manualProd state.Ban
	if err = json.Unmarshal(resProd.Body.Bytes(), &manualProd); err != nil {
		t.Fatal(err)
	}

	// Trigger WAF auto bans on lab/api and lab/web.
	for _, target := range []struct {
		app, ip string
	}{
		{"api", "198.51.100.1"},
		{"api", "198.51.100.2"},
		{"web", "198.51.100.3"},
	} {
		req := httptest.NewRequest("GET", "/?q=%3Cscript%3E", nil)
		req.RemoteAddr = target.ip + ":1234"
		w := httptest.NewRecorder()
		if adm := h.Traffic.Admit(w, req, "lab", target.app, ""); adm != nil {
			adm.Close()
			t.Fatalf("expected WAF block for %s/%s", target.app, target.ip)
		}
	}

	// GET /traffic/bans exposes attribution fields.
	listRes := request(t, s, "traffic/bans", "", owner, csrf, 200)
	var listed []state.Ban
	if err = json.Unmarshal(listRes.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 5 {
		t.Fatalf("expected 5 bans, got %d: %+v", len(listed), listed)
	}
	var autoRuleID string
	var labAutoIDs []string
	for _, b := range listed {
		if b.Source == "auto" {
			if b.RuleID == "" || b.Score <= 0 || b.Reason == "" {
				t.Fatalf("missing attribution on auto ban: %+v", b)
			}
			autoRuleID = b.RuleID
			if b.Environment == "lab" && b.App == "api" {
				labAutoIDs = append(labAutoIDs, b.ID)
			}
		}
	}

	// RBAC: labadmin cannot bulk-unban prod ban (403) or flush prod (403).
	request(t, s, "traffic/bans", fmt.Sprintf(`{"action":"bulk_unban","ids":[%q]}`, manualProd.ID), labCookie, labCSRF, 403)
	request(t, s, "traffic/bans", `{"action":"flush","environment":"prod"}`, labCookie, labCSRF, 403)

	// Bulk unban the two auto bans on lab/api.
	bulkRes := request(t, s, "traffic/bans", fmt.Sprintf(`{"action":"bulk_unban","ids":[%q,%q]}`, labAutoIDs[0], labAutoIDs[1]), labCookie, labCSRF, 200)
	var bulkOut struct{ Removed int }
	if err = json.Unmarshal(bulkRes.Body.Bytes(), &bulkOut); err != nil || bulkOut.Removed != 2 {
		t.Fatalf("expected 2 removed, got %s", bulkRes.Body.String())
	}

	// Flush remaining auto ban by ruleId (lab/web).
	flushRes := request(t, s, "traffic/bans", fmt.Sprintf(`{"action":"flush","ruleId":%q}`, autoRuleID), labCookie, labCSRF, 200)
	var flushOut struct{ Removed int }
	if err = json.Unmarshal(flushRes.Body.Bytes(), &flushOut); err != nil || flushOut.Removed != 1 {
		t.Fatalf("expected 1 removed by ruleId flush, got %s", flushRes.Body.String())
	}

	// Single unban (backward-compatible payload) removes manualLab.
	request(t, s, "traffic/bans", fmt.Sprintf(`{"id":%q}`, manualLab.ID), labCookie, labCSRF, 204)

	// Flush prod by environment removes manualProd.
	flushProd := request(t, s, "traffic/bans", `{"action":"flush","environment":"prod"}`, owner, csrf, 200)
	if err = json.Unmarshal(flushProd.Body.Bytes(), &flushOut); err != nil || flushOut.Removed != 1 {
		t.Fatalf("expected 1 removed by prod flush, got %s", flushProd.Body.String())
	}
}

func TestBanCircuitBreakerAlertIncident(t *testing.T) {
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	for _, app := range []string{"one", "two"} {
		if err = s.db.ConfigureApp("owner", "lab", app, state.Config{Kind: "static"}, true); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.db.SavePolicy("owner", "lab", `{"banAfter":1,"banMinutes":10,"waf":"block"}`); err != nil {
		t.Fatal(err)
	}
	if err = h.Traffic.Reload(); err != nil {
		t.Fatal(err)
	}
	h.Traffic.SetAppBanCap(2)

	// Trip lab/one's circuit breaker by filling its 2-ban cap.
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		req := httptest.NewRequest("GET", "/?q=%3Cscript%3E", nil)
		req.RemoteAddr = ip + ":100"
		w := httptest.NewRecorder()
		if adm := h.Traffic.Admit(w, req, "lab", "one", ""); adm != nil {
			adm.Close()
		}
	}
	// Run checkIncidents (called by RunAlerts) and verify circuit-breaker incident is opened for lab/one only.
	s.checkIncidents(t.Context(), time.Now())
	incidents, err := s.db.Incidents(state.Identity{Username: "owner", Global: true})
	if err != nil {
		t.Fatal(err)
	}
	foundOne := false
	foundTwo := false
	for _, inc := range incidents {
		if inc.Reason == "Automatic ban circuit breaker open" {
			if inc.Environment == "lab" && inc.App == "one" {
				foundOne = true
			}
			if inc.Environment == "lab" && inc.App == "two" {
				foundTwo = true
			}
		}
	}
	if !foundOne || foundTwo {
		t.Fatalf("expected circuit-breaker incident on lab/one only, got %+v", incidents)
	}
}
