package admin

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestAuditRetentionAPI(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "audit/retention", "", "", "", 401)
	w := request(t, s, "audit/retention", "", owner, csrf, 200)
	var policy map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &policy); err != nil || len(policy) != 2 || policy["days"] != float64(90) || policy["mode"] != "prune" {
		t.Fatal("default policy", w.Body.String(), err)
	}
	for _, body := range []string{
		`{"days":0,"mode":"prune"}`,
		`{"days":3651,"mode":"archive"}`,
		`{"days":30,"mode":"delete"}`,
		`{"days":30,"mode":"prune"}`,
		`{"days":30,"mode":"archive"}`,
		`{"days":30,"mode":"archive","confirm":false}`,
		`{"days":30,"mode":"prune","extra":1,"confirm":true}`,
	} {
		request(t, s, "audit/retention", body, owner, csrf, 400)
	}
	request(t, s, "audit/retention", `{"days":30,"mode":"keep"}`, owner, csrf, 204)
	request(t, s, "audit/retention", `{"days":30,"mode":"archive","confirm":true}`, owner, csrf, 204)
	w = request(t, s, "audit/retention", "", owner, csrf, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &policy); err != nil || policy["days"] != float64(30) || policy["mode"] != "archive" {
		t.Fatal("updated policy", w.Body.String(), err)
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"audit.retention"`) || !strings.Contains(audit, `"target":"archive/30"`) {
		t.Fatal("retention change not audited", audit)
	}
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	pass := rand.Text()
	request(t, s, "users", `{"create":true,"username":"editor","password":"`+pass+`","roles":{"lab":"admin"}}`, owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	request(t, s, "audit/retention", "", editor, editorCSRF, 403)
	request(t, s, "audit/retention", `{"days":30,"mode":"keep"}`, editor, editorCSRF, 403)
}

func TestAuditRetentionFailureOpensAndResolvesIncident(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "audit/retention", `{"days":1,"mode":"archive","confirm":true}`, owner, csrf, 204)
	if err := s.db.Record("owner", "test.event", "lab"); err != nil {
		t.Fatal(err)
	}
	blocking := filepath.Join(s.db.DataDir(), "audit-archives")
	if err := os.WriteFile(blocking, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(48 * time.Hour)
	s.runSchedulesOnce(t.Context(), now)
	incidents, err := s.db.Incidents(state.Identity{Username: "owner", Global: true})
	if err != nil || len(incidents) != 1 || incidents[0].Reason != "Audit retention failed" || !incidents[0].Critical || incidents[0].Resolved != 0 {
		t.Fatal("missing retention incident", incidents, err)
	}
	if err = os.Remove(blocking); err != nil {
		t.Fatal(err)
	}
	s.runSchedulesOnce(t.Context(), now)
	incidents, err = s.db.Incidents(state.Identity{Username: "owner", Global: true})
	if err != nil || len(incidents) != 1 || incidents[0].Resolved == 0 {
		t.Fatal("retention incident not resolved", incidents, err)
	}
}

func TestAuditFailureOutcomeAPI(t *testing.T) {
	s, code := newServer(t)
	request(t, s, "login", `{"username":"nobody","password":"wrong"}`, "", "", 401)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	var events []state.Event
	if err := json.Unmarshal(request(t, s, "audit", "", owner, csrf, 200).Body.Bytes(), &events); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, event := range events {
		seen[event.Action] = event.Outcome
	}
	if seen["login.rejected"] != state.OutcomeFailure || seen["login"] != state.OutcomeSuccess || seen["setup"] != state.OutcomeSuccess {
		t.Fatal("missing audit outcomes", seen)
	}
}
