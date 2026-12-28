package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/fleet"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/traffic"
)

type spokeFixture struct {
	server *Server
	owner  string
	csrf   string
	relay  *httptest.Server
	link   state.FleetLink
	token  string
	caPEM  string
}

func newSpokeFixture(t *testing.T) *spokeFixture {
	t.Helper()
	server, code := newServer(t)
	owner, csrf := signIn(t, server, "owner", rand.Text(), code)
	request(t, server, "environments", `{"key":"spoke-env","name":"Spoke Env"}`, owner, csrf, 201)
	w := request(t, server, "fleet/links", `{"name":"hub-link","role":"admin","ipAllow":["127.0.0.1/32"]}`, owner, csrf, 201)
	var created struct {
		Link  state.FleetLink `json:"link"`
		Token string          `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.Token == "" || created.Link.ID == "" || len(created.Link.IPAllow) != 1 || created.Link.IPAllow[0] != "127.0.0.1/32" {
		t.Fatal("create link credential", w.Body.String(), err)
	}
	relay := httptest.NewTLSServer(server.RelayHandler())
	t.Cleanup(relay.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: relay.Certificate().Raw}))
	return &spokeFixture{server: server, owner: owner, csrf: csrf, relay: relay, link: created.Link, token: created.Token, caPEM: ca}
}

func configureSpoke(t *testing.T, hub *Server, owner, csrf, key, name, rawURL, credential, caPEM string, allowHTTP, create bool) *httptest.ResponseRecorder {
	t.Helper()
	body := fmt.Sprintf(`{"key":%q,"name":%q,"url":%q,"credential":%q,"allowHttp":%t,"caPem":%q,"create":%t}`, key, name, rawURL, credential, allowHTTP, caPEM, create)
	r := httptest.NewRequest("POST", "http://"+host+api+"fleet/spokes/configure", strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://"+host)
	r.Header.Set("Cookie", owner)
	r.Header.Set("X-CSRF-Token", csrf)
	w := httptest.NewRecorder()
	hub.ServeHTTP(w, r)
	return w
}

func TestFleetProxyAuditOverviewAndChaining(t *testing.T) {
	spoke := newSpokeFixture(t)
	hub, code := newServer(t)
	owner, csrf := signIn(t, hub, "owner", rand.Text(), code)
	h, err := hosting.New(hub.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	hub.WithHost(h)
	if w := configureSpoke(t, hub, owner, csrf, "spoke-a", "Spoke A", spoke.relay.URL, spoke.token, spoke.caPEM, false, true); w.Code != 204 {
		t.Fatal("configure HTTPS spoke", w.Body.String())
	}
	// Metadata never returns the stored credential.
	list := request(t, hub, "fleet/spokes", "", owner, csrf, 200).Body.String()
	if !strings.Contains(list, `"key":"spoke-a"`) || !strings.Contains(list, `"hasCredential":true`) || strings.Contains(list, spoke.token) || strings.Contains(list, "credential") {
		t.Fatal("spoke list exposed credential or omitted metadata", list)
	}
	// HTTPS is enforced unless the explicit scoped exception is enabled.
	if w := configureSpoke(t, hub, owner, csrf, "plain", "Plain", "http://127.0.0.1:1", spoke.token, "", false, true); w.Code != 400 {
		t.Fatal("plain HTTP accepted without exception", w.Code, w.Body.String())
	}
	// Proxy an API mutation, audit on the spoke with actor and hub source.
	created := request(t, hub, "fleet/proxy/spoke-a/environments", `{"key":"remote-env","name":"Remote Env"}`, owner, csrf, 201)
	if strings.Contains(created.Body.String(), spoke.token) {
		t.Fatal("credential leaked to browser")
	}
	envs, err := spoke.server.db.Environments()
	if err != nil || len(envs) != 2 {
		t.Fatal("proxied mutation missing on spoke", envs, err)
	}
	// Proxy read and live overview.
	body := request(t, hub, "fleet/proxy/spoke-a/overview", "", owner, csrf, 200).Body.String()
	if !strings.Contains(body, "remote-env") || !strings.Contains(body, `"version":"test"`) || strings.Contains(body, spoke.token) {
		t.Fatal("proxied overview", body)
	}
	overviewBody := request(t, hub, "fleet/overview", "", owner, csrf, 200).Body.String()
	var statuses []fleet.SpokeStatus
	if err := json.Unmarshal([]byte(overviewBody), &statuses); err != nil || len(statuses) != 1 || !statuses[0].Online || statuses[0].Status == nil || statuses[0].Status.Version != "test" || statuses[0].Status.Environments != 2 {
		t.Fatal("live overview", overviewBody, err)
	}
	if strings.Contains(overviewBody, spoke.token) {
		t.Fatal("overview leaked credential")
	}
	// Creating state on the hub does not copy or alter spoke state.
	hubEnvs, err := hub.db.Environments()
	if err != nil || len(hubEnvs) != 0 {
		t.Fatal("hub copied spoke environments", hubEnvs, err)
	}
	// Add another environment on the spoke and observe it live without copying.
	request(t, spoke.server, "environments", `{"key":"live-env","name":"Live Env"}`, spoke.owner, spoke.csrf, 201)
	overviewBody = request(t, hub, "fleet/overview", "", owner, csrf, 200).Body.String()
	statuses = nil
	if err := json.Unmarshal([]byte(overviewBody), &statuses); err != nil || statuses[0].Status.Environments != 3 {
		t.Fatal("overview not live", overviewBody, err)
	}
	// Test endpoint.
	testBody := request(t, hub, "fleet/spokes/test", `{"key":"spoke-a"}`, owner, csrf, 200).Body.String()
	if !strings.Contains(testBody, `"online":true`) || strings.Contains(testBody, spoke.token) {
		t.Fatal("spoke test", testBody)
	}
	// Spoke audit carries relay actor and hub source.
	events, err := spoke.server.db.Audit()
	if err != nil {
		t.Fatal(err)
	}
	var relayAudit, mutationAudit bool
	for _, event := range events {
		if event.Action == "fleet.relay" && event.Actor == "relay:owner@127.0.0.1" && event.Source == "127.0.0.1" && event.Outcome == state.OutcomeSuccess {
			relayAudit = true
		}
		if event.Action == "environment.create" && strings.HasPrefix(event.Actor, "relay:owner@127.0.0.1") {
			mutationAudit = true
		}
		if strings.Contains(event.Actor+event.Target+event.Source, spoke.token) {
			t.Fatal("credential in spoke audit")
		}
	}
	if !relayAudit || !mutationAudit {
		t.Fatal("relay audit missing", events)
	}
	// Anti-chaining: hub refuses fleet paths before contacting the spoke.
	if w := request(t, hub, "fleet/proxy/spoke-a/fleet/links", "", owner, csrf, 403); !strings.Contains(w.Body.String(), "chain") {
		t.Fatal("hub chain refusal", w.Body.String())
	}
	// Direct relay request to fleet routes is also rejected and audited.
	req := httptest.NewRequest("GET", "http://spoke.example.test/neosco-launcher/api/v1/fleet/spokes", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set(fleet.HeaderKey, spoke.token)
	req.Header.Set(fleet.HeaderActor, "owner")
	req.Header.Set(fleet.HeaderDepth, "1")
	w := httptest.NewRecorder()
	spoke.server.RelayHandler().ServeHTTP(w, req)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "chain") {
		t.Fatal("spoke chain refusal", w.Code, w.Body.String())
	}
	req = httptest.NewRequest("GET", "http://spoke.example.test/neosco-launcher/api/v1/node-status", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set(fleet.HeaderKey, spoke.token)
	req.Header.Set(fleet.HeaderDepth, "2")
	w = httptest.NewRecorder()
	spoke.server.RelayHandler().ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("depth limit refusal", w.Code, w.Body.String())
	}
	// Diagnostics include the linked node.
	checks := request(t, hub, "diagnostics", `{"kind":"local"}`, owner, csrf, 200).Body.String()
	if !strings.Contains(checks, "Linked launcher · Spoke A") || !strings.Contains(checks, "Online") {
		t.Fatal("linked node diagnostic", checks)
	}
	// Non-global users cannot manage fleet settings or use the proxy.
	pass := rand.Text()
	request(t, hub, "users", fmt.Sprintf(`{"username":"viewer","password":%q,"create":true,"roles":{}}`, pass), owner, csrf, 204)
	viewer, viewerCSRF := signIn(t, hub, "viewer", pass, "")
	request(t, hub, "fleet/spokes", "", viewer, viewerCSRF, 403)
	request(t, hub, "fleet/proxy/spoke-a/overview", "", viewer, viewerCSRF, 403)
}

func TestFleetPlainHTTPExceptionAndRelaySecurity(t *testing.T) {
	spoke := newSpokeFixture(t)
	// Plain HTTP relay listener helper.
	plain := httptest.NewServer(spoke.server.RelayHandler())
	defer plain.Close()
	hub, code := newServer(t)
	owner, csrf := signIn(t, hub, "owner", rand.Text(), code)
	if w := configureSpoke(t, hub, owner, csrf, "plain", "Plain Spoke", plain.URL, spoke.token, "", true, true); w.Code != 204 {
		t.Fatal("explicit HTTP exception", w.Body.String())
	}
	body := request(t, hub, "fleet/proxy/plain/overview", "", owner, csrf, 200).Body.String()
	if !strings.Contains(body, "spoke-env") || strings.Contains(body, spoke.token) {
		t.Fatal("plain HTTP proxy", body)
	}
	// Unreachable spoke reports a sanitized error without leaking the credential.
	if w := configureSpoke(t, hub, owner, csrf, "down", "Down", "https://127.0.0.1:1", "secret-down-token", "", false, true); w.Code != 204 {
		t.Fatal("configure down spoke", w.Code, w.Body.String())
	}
	down := request(t, hub, "fleet/overview", "", owner, csrf, 200).Body.String()
	if !strings.Contains(down, `"online":false`) || !strings.Contains(down, `"error"`) || strings.Contains(down, "secret-down-token") {
		t.Fatal("unreachable overview", down)
	}
	if w := request(t, hub, "fleet/proxy/down/overview", "", owner, csrf, 502); strings.Contains(w.Body.String(), "secret-down-token") {
		t.Fatal("proxy error leaked credential", w.Body.String())
	}
	// Spoke-side invalid credential brute force lockout and audit.
	spoke2, code2 := newServer(t)
	spokeOwner, spokeCSRF := signIn(t, spoke2, "owner", rand.Text(), code2)
	w := request(t, spoke2, "fleet/links", `{"name":"limited","role":"admin","ipAllow":["192.0.2.0/24"]}`, spokeOwner, spokeCSRF, 201)
	var created struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	relayReq := func(remote, token, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://spoke.example.test/neosco-launcher/api/v1/"+path, nil)
		r.RemoteAddr = remote
		if token != "" {
			r.Header.Set(fleet.HeaderKey, token)
		}
		r.Header.Set(fleet.HeaderDepth, "1")
		rec := httptest.NewRecorder()
		spoke2.RelayHandler().ServeHTTP(rec, r)
		return rec
	}
	if rec := relayReq("127.0.0.1:5555", created.Token, "node-status"); rec.Code != 403 {
		t.Fatal("IP allowlist not enforced", rec.Code, rec.Body.String())
	}
	if rec := relayReq("192.0.2.10:5555", created.Token, "node-status"); rec.Code != 200 {
		t.Fatal("allowed hub rejected", rec.Code, rec.Body.String())
	}
	for i := 0; i < 5; i++ {
		if rec := relayReq("198.51.100.9:5555", "nsl.bad.token", "node-status"); rec.Code != 401 {
			t.Fatal("invalid relay credential", i, rec.Code)
		}
	}
	if rec := relayReq("198.51.100.9:5555", "nsl.bad.token", "node-status"); rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Fatal("relay brute force not limited", rec.Code, rec.Header())
	}
	// Local credential routes are never reachable through relay.
	if rec := relayReq("192.0.2.10:5555", created.Token, "service/stop-all"); rec.Code != 404 {
		t.Fatal("local credential route exposed to relay", rec.Code)
	}
	// Credential rotation, revocation and IP allowlist update through API.
	request(t, spoke2, "fleet/links/revoke", fmt.Sprintf(`{"id":%q}`, mustLinkID(t, spoke2, "limited")), spokeOwner, spokeCSRF, 204)
	if rec := relayReq("192.0.2.10:5555", created.Token, "node-status"); rec.Code != 401 {
		t.Fatal("revoked relay credential accepted", rec.Code)
	}
}

func TestRelayPathAndLogoutFactorSafety(t *testing.T) {
	for _, bad := range []string{"", "/", "//fleet/links", "/logout", "fleet/links", "totp/start"} {
		if _, allowed, _ := RelayPath(Base + "api/v1/" + bad); allowed {
			t.Fatalf("RelayPath unexpectedly allowed %q", bad)
		}
	}
	spoke, code := newServer(t)
	owner, csrf := signIn(t, spoke, "owner", rand.Text(), code)
	w := request(t, spoke, "fleet/links", `{"name":"hub","role":"admin"}`, owner, csrf, 201)
	var created struct {
		Link struct {
			ID      string `json:"id"`
			Created int64  `json:"created"`
		} `json:"link"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.Link.ID == "" {
		t.Fatalf("create link: %v %s", err, w.Body.String())
	}
	// Rotating a link must update the Rotated timestamp (not overwrite with stale column).
	time.Sleep(1100 * time.Millisecond)
	rotated := request(t, spoke, "fleet/links/rotate", fmt.Sprintf(`{"id":%q}`, created.Link.ID), owner, csrf, 200)
	var rot struct {
		Link struct {
			Rotated int64 `json:"rotated"`
			Created int64 `json:"created"`
		} `json:"link"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &rot); err != nil || rot.Link.Rotated <= rot.Link.Created || rot.Token == "" {
		t.Fatalf("rotate did not advance rotated timestamp: %s", rotated.Body.String())
	}
	// Relay requests must never panic or deadlock when calling logout or totp routes.
	for _, route := range []string{"logout", "totp/start"} {
		r := httptest.NewRequest("POST", "http://spoke.example.test/neosco-launcher/api/v1/"+route, strings.NewReader("{}"))
		r.RemoteAddr = "127.0.0.1:5555"
		r.Header.Set(fleet.HeaderKey, rot.Token)
		r.Header.Set(fleet.HeaderDepth, "1")
		rec := httptest.NewRecorder()
		spoke.RelayHandler().ServeHTTP(rec, r)
		if rec.Code != 403 && rec.Code != 404 {
			t.Fatalf("relay %s returned unexpected status %d", route, rec.Code)
		}
	}
	// Verify server mutex is still responsive after relay logout/factor rejections.
	request(t, spoke, "overview", "", owner, csrf, 200)
}

func mustLinkID(t *testing.T, s *Server, name string) string {
	t.Helper()
	links, err := s.db.FleetLinks()
	if err != nil || len(links) != 1 || links[0].Name != name {
		t.Fatal("link lookup", links, err)
	}
	return links[0].ID
}

func TestFleetLinkRotationAPI(t *testing.T) {
	spoke, code := newServer(t)
	owner, csrf := signIn(t, spoke, "owner", rand.Text(), code)
	w := request(t, spoke, "fleet/links", `{"name":"primary","role":"operator","ipAllow":["192.0.2.0/24"]}`, owner, csrf, 201)
	var created struct {
		Link  state.FleetLink `json:"link"`
		Token string          `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.Token == "" || created.Link.Role != "operator" {
		t.Fatal("create", w.Body.String(), err)
	}
	if !strings.Contains(request(t, spoke, "fleet/links", "", owner, csrf, 200).Body.String(), `"name":"primary"`) {
		t.Fatal("link list")
	}
	rotated := request(t, spoke, "fleet/links/rotate", fmt.Sprintf(`{"id":%q}`, created.Link.ID), owner, csrf, 200)
	var next struct {
		Link  state.FleetLink `json:"link"`
		Token string          `json:"token"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &next); err != nil || next.Token == "" || next.Token == created.Token {
		t.Fatal("rotate", rotated.Body.String(), err)
	}
	request(t, spoke, "fleet/links/rotate", `{"id":"0000000000000000"}`, owner, csrf, 404)
	request(t, spoke, "fleet/links/revoke", fmt.Sprintf(`{"id":%q}`, created.Link.ID), owner, csrf, 204)
	request(t, spoke, "fleet/links/revoke", fmt.Sprintf(`{"id":%q}`, created.Link.ID), owner, csrf, 404)
}

func TestFleetBulkUpdates(t *testing.T) {
	type fakeSpoke struct {
		checkCalls, applyCalls atomic.Int32
		applied                atomic.Bool
		failApply              bool
		delayStatus            bool
		degraded               atomic.Bool
	}
	fakes := []*fakeSpoke{{}, {failApply: true}, {delayStatus: true}}
	servers := make([]*httptest.Server, len(fakes))
	for i, fake := range fakes {
		i, fake := i, fake
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(fleet.HeaderKey) == "" || r.Header.Get(fleet.HeaderActor) != "owner" || r.Header.Get(fleet.HeaderDepth) != "1" {
				w.WriteHeader(401)
				return
			}
			switch r.URL.Path {
			case fleet.API + "updates/check":
				fake.checkCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if i == 2 {
					// This target must never be reached after an earlier failure.
					w.Write([]byte(`{"current":"0.1.0","available":true,"version":"0.9.0","sha256":"` + strings.Repeat("a", 64) + `"}`))
					return
				}
				w.Write([]byte(`{"current":"0.1.0","available":true,"version":"0.9.0","notes":"synthetic","sha256":"` + strings.Repeat("b", 64) + `"}`))
			case fleet.API + "updates/apply":
				fake.applyCalls.Add(1)
				var req struct {
					Version, SHA256 string
					Confirm         bool
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil || req.Version != "0.9.0" || req.SHA256 != strings.Repeat("b", 64) || !req.Confirm {
					w.WriteHeader(400)
					return
				}
				if fake.failApply {
					w.WriteHeader(422)
					w.Write([]byte(`{"code":"selfcheck","message":"synthetic update failure"}`))
					return
				}
				fake.applied.Store(true)
				w.WriteHeader(202)
				w.Write([]byte(`{"status":"restarting","version":"0.9.0"}`))
			case fleet.API + "node-status":
				w.Header().Set("Content-Type", "application/json")
				version := "0.1.0"
				if fake.applied.Load() && !fake.delayStatus {
					version = "0.9.0"
				}
				health := "ready"
				if fake.degraded.Load() {
					health = "degraded"
				}
				fmt.Fprintf(w, `{"version":%q,"schema":42,"health":%q,"environments":1,"applications":1,"running":1,"checkedAt":1}`, version, health)
			default:
				w.WriteHeader(404)
			}
		}))
		defer server.Close()
		servers[i] = server
	}
	hub, code := newServer(t)
	hub.fleetReadyTimeout = 300_000_000 // 300ms for readiness timeout tests
	owner, csrf := signIn(t, hub, "owner", rand.Text(), code)
	for i, server := range servers {
		key := []string{"one", "two", "three"}[i]
		if w := configureSpoke(t, hub, owner, csrf, key, "Spoke "+key, server.URL, "credential-"+key, "", true, true); w.Code != 204 {
			t.Fatal("configure fake spoke", key, w.Body.String())
		}
	}
	checked := request(t, hub, "fleet/updates/check", `{"keys":["one","two"]}`, owner, csrf, 200)
	var rows []fleetUpdateCheck
	if err := json.Unmarshal(checked.Body.Bytes(), &rows); err != nil || len(rows) != 2 || rows[0].Result.Version != "0.9.0" || !rows[0].Result.Available || rows[1].Key != "two" {
		t.Fatal("bulk check", checked.Body.String(), err)
	}
	request(t, hub, "fleet/updates/apply", `{"keys":["one","two"],"version":"v0.9.0","confirm":true}`, owner, csrf, 400)
	request(t, hub, "fleet/updates/apply", `{"keys":["one"],"version":"0.9.0","confirm":false}`, owner, csrf, 400)
	// A different build may be signed for the same version after review.
	pinned := `{"keys":["one","two"],"version":"0.9.0","confirm":true,"sha256ByKey":{"one":"` + strings.Repeat("c", 64) + `","two":"` + strings.Repeat("b", 64) + `"}}`
	request(t, hub, "fleet/updates/apply", strings.Replace(pinned, `"one":"`, `"other":"`, 1), owner, csrf, 400)
	request(t, hub, "fleet/updates/apply", strings.Replace(pinned, strings.Repeat("c", 64), "invalid", 1), owner, csrf, 400)
	changed := request(t, hub, "fleet/updates/apply", pinned, owner, csrf, 200)
	if !strings.Contains(changed.Body.String(), "changed since review") || !strings.Contains(changed.Body.String(), `"paused":1`) ||
		fakes[0].applyCalls.Load() != 0 || fakes[1].applyCalls.Load() != 0 {
		t.Fatal("applied or advanced past changed build", changed.Body.String())
	}
	applied := request(t, hub, "fleet/updates/apply", `{"keys":["one","two","three"],"version":"0.9.0","confirm":true}`, owner, csrf, 200)
	var summary fleetUpdateSummary
	if err := json.Unmarshal(applied.Body.Bytes(), &summary); err != nil || summary.Updated != 1 || summary.Failed != 1 || summary.Paused != 1 || summary.Complete || len(summary.Results) != 3 {
		t.Fatal("bulk apply summary", applied.Body.String(), err)
	}
	if summary.Results[0].Status != "updated" || summary.Results[1].Status != "failed" || !strings.Contains(summary.Results[1].Message, "synthetic update failure") || summary.Results[2].Status != "paused" {
		t.Fatal("bulk apply results", summary.Results)
	}
	if !fakes[0].applied.Load() || fakes[1].applyCalls.Load() != 1 || fakes[1].applied.Load() || fakes[2].checkCalls.Load() != 0 || fakes[2].applyCalls.Load() != 0 {
		t.Fatal("bulk apply ordering or pause failure", fakes)
	}
	audit := request(t, hub, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"fleet.update"`) || !strings.Contains(audit, `"outcome":"failure"`) {
		t.Fatal("bulk update not audited", audit)
	}
	// Success path with readiness confirmed independently.
	onlyOne := request(t, hub, "fleet/updates/apply", `{"keys":["one"],"version":"0.9.0","confirm":true,"sha256ByKey":{"one":"`+strings.Repeat("b", 64)+`"}}`, owner, csrf, 200)
	summary = fleetUpdateSummary{}
	if err := json.Unmarshal(onlyOne.Body.Bytes(), &summary); err != nil || summary.Updated != 1 || summary.Failed != 0 || !summary.Complete {
		t.Fatal("single bulk apply", onlyOne.Body.String(), err)
	}
	// Readiness timeout pauses remaining targets.
	hub.fleetReadyTimeout = 150_000_000
	fakes[0].degraded.Store(true)
	before := fakes[1].applyCalls.Load()
	degraded := request(t, hub, "fleet/updates/apply", `{"keys":["one","two"],"version":"0.9.0","confirm":true}`, owner, csrf, 200)
	if !strings.Contains(degraded.Body.String(), "degraded") || fakes[1].applyCalls.Load() != before {
		t.Fatal("advanced through degraded node", degraded.Body.String())
	}
	fakes[0].degraded.Store(false)
	// Flip one into a target that reports the old version to simulate readiness failure.
	fakes[0].delayStatus = true
	// A fresh spoke key reusing the same server.
	if w := configureSpoke(t, hub, owner, csrf, "slow", "Slow", servers[0].URL, "credential-slow", "", true, true); w.Code != 204 {
		t.Fatal("configure slow spoke", w.Body.String())
	}
	slow := request(t, hub, "fleet/updates/apply", `{"keys":["slow","two"],"version":"0.9.0","confirm":true}`, owner, csrf, 200)
	summary = fleetUpdateSummary{}
	if err := json.Unmarshal(slow.Body.Bytes(), &summary); err != nil || summary.Failed != 1 || summary.Paused != 1 || !strings.Contains(summary.Results[0].Message, "readiness") {
		t.Fatal("readiness timeout", slow.Body.String(), err)
	}
}

func TestFleetStreamingProxy(t *testing.T) {
	// Fake spoke validates the stored credential and streams SSE chunks.
	release := make(chan struct{})
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(fleet.HeaderKey) != "stream-credential" || r.URL.Path != fleet.API+"traffic/events" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		fmt.Fprint(w, "data: second\n\n")
		w.(http.Flusher).Flush()
	}))
	defer fake.Close()
	hub, code := newServer(t)
	owner, csrf := signIn(t, hub, "owner", rand.Text(), code)
	if w := configureSpoke(t, hub, owner, csrf, "stream", "Stream", fake.URL, "stream-credential", "", true, true); w.Code != 204 {
		t.Fatal("configure stream spoke", w.Body.String())
	}
	live := httptest.NewServer(hub)
	defer live.Close()
	// The admin server validates Host against its configured loopback address.
	// Use the real listener address and create a fresh session through it.
	parsedHost := strings.TrimPrefix(live.URL, "http://")
	hub.addr = parsedHost
	hub.cookie = "neosco_" + strings.ReplaceAll(parsedHost, ":", "_")
	// Existing session cookie has the old name; current() uses the new cookie name.
	// Log in again using the known password by creating a new setup account is impossible;
	// use direct session injection for the streaming request.
	hub.sessionsMu.RLock()
	var sessionID string
	for id := range hub.sessions {
		sessionID = id
	}
	hub.sessionsMu.RUnlock()
	if sessionID == "" {
		t.Fatal("missing session")
	}
	req, err := http.NewRequest("GET", live.URL+"/neosco-launcher/api/v1/fleet/proxy/stream/traffic/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", hub.cookie+"="+sessionID)
	req.Header.Set("Accept", "text/event-stream")
	client := &http.Client{}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatal("stream response", res.StatusCode, res.Header)
	}
	done := make(chan string, 1)
	go func() {
		read := make([]byte, 32)
		n, _ := res.Body.Read(read)
		done <- string(read[:n])
	}()
	select {
	case first := <-done:
		if !strings.Contains(first, "data: first") {
			t.Fatal("unexpected first chunk", first)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream was buffered")
	}
	close(release)
	rest, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	if !strings.Contains(string(rest), "data: second") {
		t.Fatal("rest of stream missing", string(rest))
	}
}

func TestRelayBypassesPublicTrafficPolicy(t *testing.T) {
	spoke := newSpokeFixture(t)
	if err := spoke.server.db.SavePolicy("owner", "*", `{"deny":["0.0.0.0/0","::/0"]}`); err != nil {
		t.Fatal(err)
	}
	host, err := hosting.New(spoke.server.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	spoke.server.WithHost(host)
	view, err := host.Traffic.Edit("owner", traffic.Input{Action: "inspect", Sample: &traffic.Sample{Address: "192.0.2.5", Path: "/", Method: "GET"}})
	if err != nil || view.Decision != "address restriction" {
		t.Fatal("public policy did not restrict traffic", view, err)
	}
	// The dedicated relay listener does not pass through public application
	// WAF, GeoIP or rate-limit admission.
	req := httptest.NewRequest("GET", "http://spoke.example.test/neosco-launcher/api/v1/node-status", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set(fleet.HeaderKey, spoke.token)
	req.Header.Set(fleet.HeaderActor, "owner")
	req.Header.Set(fleet.HeaderDepth, "1")
	w := httptest.NewRecorder()
	spoke.server.RelayHandler().ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"health"`) {
		t.Fatal("relay request was blocked by public policy", w.Code, w.Body.String())
	}
}

func TestFleetCustomCAConnectionReuse(t *testing.T) {
	var newConns atomic.Int32
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(fleet.HeaderKey) != "spoke-token" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"version":"0.9.0","schema":42,"health":"ready","environments":1,"applications":1,"running":1,"checkedAt":1}`))
	}))
	relay.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			newConns.Add(1)
		}
	}
	relay.StartTLS()
	defer relay.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: relay.Certificate().Raw}))

	hub, code := newServer(t)
	defer hub.CloseEvents()
	owner, csrf := signIn(t, hub, "owner", rand.Text(), code)
	if w := configureSpoke(t, hub, owner, csrf, "reuse-spoke", "Reuse Spoke", relay.URL, "spoke-token", caPEM, false, true); w.Code != 204 {
		t.Fatal("configure spoke", w.Code, w.Body.String())
	}

	sp, cred, err := hub.db.FleetSpoke("reuse-spoke")
	if err != nil {
		t.Fatal(err)
	}
	// 10 sequential requests via fleetClient and fleetProxy should reuse 1 TLS connection.
	for i := 0; i < 5; i++ {
		client, err := hub.fleetClient(sp, cred, "owner")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Status(context.Background()); err != nil {
			t.Fatalf("status %d: %v", i, err)
		}
	}
	for i := 0; i < 5; i++ {
		request(t, hub, "fleet/proxy/reuse-spoke/node-status", "", owner, csrf, 200)
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected 1 TLS connection across 10 custom-CA requests, got %d", got)
	}
}

func newDistinctCATLSServer(t *testing.T, handler http.Handler, connState func(net.Conn, http.ConnState)) (*httptest.Server, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca-" + rand.Text()},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		}},
	}
	if connState != nil {
		srv.Config.ConnState = connState
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return srv, caPEM
}

func TestFleetCustomCAIsolation(t *testing.T) {
	newRelay := func(token string) (*httptest.Server, string) {
		return newDistinctCATLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(fleet.HeaderKey) != token {
				w.WriteHeader(401)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"version":"0.9.0","schema":42,"health":"ready","environments":1,"applications":1,"running":1,"checkedAt":1}`))
		}), nil)
	}

	relayA, caA := newRelay("token-a")
	relayB, caB := newRelay("token-b")

	hub, code := newServer(t)
	defer hub.CloseEvents()
	owner, csrf := signIn(t, hub, "owner", rand.Text(), code)
	if w := configureSpoke(t, hub, owner, csrf, "spoke-a", "Spoke A", relayA.URL, "token-a", caA, false, true); w.Code != 204 {
		t.Fatal("configure spoke-a", w.Code, w.Body.String())
	}
	if w := configureSpoke(t, hub, owner, csrf, "spoke-b", "Spoke B", relayB.URL, "token-b", caB, false, true); w.Code != 204 {
		t.Fatal("configure spoke-b", w.Code, w.Body.String())
	}

	// Warm both spokes so both isolated transports are active in the pool.
	request(t, hub, "fleet/proxy/spoke-a/node-status", "", owner, csrf, 200)
	request(t, hub, "fleet/proxy/spoke-b/node-status", "", owner, csrf, 200)

	hub.fleetTransportsMu.Lock()
	entryA, okA := hub.fleetTransports["spoke-a"]
	entryB, okB := hub.fleetTransports["spoke-b"]
	hub.fleetTransportsMu.Unlock()
	if !okA || !okB || entryA.transport == entryB.transport {
		t.Fatalf("expected distinct cached transports for spoke-a and spoke-b")
	}

	// Spoke A (CA A) must reject Server B's certificate (signed only by CA B) while both remain active.
	crossA, err := hub.fleetClient(state.FleetSpoke{Key: "spoke-a", URL: relayB.URL, CAPEM: caA}, "token-b", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crossA.Status(context.Background()); err == nil {
		t.Fatal("spoke-a accepted server certificate signed only by CA B")
	}

	// Spoke B (CA B) must reject Server A's certificate (signed only by CA A).
	crossB, err := hub.fleetClient(state.FleetSpoke{Key: "spoke-b", URL: relayA.URL, CAPEM: caB}, "token-a", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crossB.Status(context.Background()); err == nil {
		t.Fatal("spoke-b accepted server certificate signed only by CA A")
	}

	// Both spokes continue working against their own servers.
	request(t, hub, "fleet/proxy/spoke-a/node-status", "", owner, csrf, 200)
	request(t, hub, "fleet/proxy/spoke-b/node-status", "", owner, csrf, 200)
}

func TestFleetTransportLifecycleEviction(t *testing.T) {
	newTrackedRelay := func(token string) (*httptest.Server, string, chan struct{}) {
		closedCh := make(chan struct{}, 16)
		srv, caPEM := newDistinctCATLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(fleet.HeaderKey) != token {
				w.WriteHeader(401)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"version":"0.9.0","schema":42,"health":"ready","environments":1,"applications":1,"running":1,"checkedAt":1}`))
		}), func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed {
				select {
				case closedCh <- struct{}{}:
				default:
				}
			}
		})
		return srv, caPEM, closedCh
	}
	waitClosed := func(label string, ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: expected idle connection to close", label)
		}
	}

	relay1, ca1, closed1 := newTrackedRelay("token-1")
	relay2, ca2, closed2 := newTrackedRelay("token-2")

	hub, code := newServer(t)
	defer hub.CloseEvents()
	owner, csrf := signIn(t, hub, "owner", rand.Text(), code)

	// 1. CA rotation via fleetConfigureSpoke evicts old transport and closes idle connections.
	if w := configureSpoke(t, hub, owner, csrf, "spoke-life", "Spoke Life", relay1.URL, "token-1", ca1, false, true); w.Code != 204 {
		t.Fatal("configure spoke-life", w.Code, w.Body.String())
	}
	request(t, hub, "fleet/proxy/spoke-life/node-status", "", owner, csrf, 200)
	hub.fleetTransportsMu.Lock()
	oldEntry, ok := hub.fleetTransports["spoke-life"]
	hub.fleetTransportsMu.Unlock()
	if !ok {
		t.Fatal("expected spoke-life transport to be cached")
	}

	if w := configureSpoke(t, hub, owner, csrf, "spoke-life", "Spoke Life", relay2.URL, "token-2", ca2, false, false); w.Code != 204 {
		t.Fatal("rotate spoke-life CA", w.Code, w.Body.String())
	}
	hub.fleetTransportsMu.Lock()
	_, stillCached := hub.fleetTransports["spoke-life"]
	hub.fleetTransportsMu.Unlock()
	if stillCached {
		t.Fatal("expected fleetConfigureSpoke to evict cached transport")
	}
	waitClosed("CA rotation", closed1)

	// Next request enforces the new CA and caches a new transport.
	request(t, hub, "fleet/proxy/spoke-life/node-status", "", owner, csrf, 200)
	hub.fleetTransportsMu.Lock()
	newEntry, ok := hub.fleetTransports["spoke-life"]
	hub.fleetTransportsMu.Unlock()
	if !ok || newEntry.transport == oldEntry.transport {
		t.Fatal("expected new cached transport after CA rotation")
	}

	// 2. fleetRemoveSpoke evicts cached entry and closes idle connections.
	request(t, hub, "fleet/spokes/remove", `{"key":"spoke-life"}`, owner, csrf, 204)
	hub.fleetTransportsMu.Lock()
	_, stillCached = hub.fleetTransports["spoke-life"]
	hub.fleetTransportsMu.Unlock()
	if stillCached {
		t.Fatal("expected fleetRemoveSpoke to evict cached transport")
	}
	waitClosed("spoke removal", closed2)

	// 3. Clearing sp.CAPEM and changing s.transport evict old entries and close idle connections.
	sp := state.FleetSpoke{Key: "spoke-inval", URL: relay1.URL, CAPEM: ca1}
	c, err := hub.fleetClient(sp, "token-1", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.fleetClient(state.FleetSpoke{Key: "spoke-inval", URL: relay1.URL, CAPEM: ""}, "token-1", "owner"); err != nil {
		t.Fatal(err)
	}
	waitClosed("empty CAPEM eviction", closed1)

	c, err = hub.fleetClient(sp, "token-1", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	hub.transport = &http.Transport{}
	c2, err := hub.fleetClient(sp, "token-1", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if c2.HTTP.Transport == c.HTTP.Transport {
		t.Fatal("expected new transport when s.transport changes")
	}
	waitClosed("base transport change", closed1)
	if _, err := c2.Status(context.Background()); err != nil {
		t.Fatal(err)
	}

	// 4. CloseEvents evicts all cached transports and closes idle connections.
	hub.CloseEvents()
	hub.fleetTransportsMu.Lock()
	remaining := len(hub.fleetTransports)
	hub.fleetTransportsMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected all cached fleet transports cleared on CloseEvents, got %d", remaining)
	}
	waitClosed("CloseEvents shutdown", closed1)
}

func TestFleetBoundedFanoutAndBatchedQueries(t *testing.T) {
	const spokeCount = 24
	var inFlight, maxInFlight atomic.Int64
	recordConcurrency := func() func() {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		return func() { inFlight.Add(-1) }
	}

	relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		done := recordConcurrency()
		defer done()
		if r.Header.Get(fleet.HeaderKey) != "fanout-token" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/node-status"):
			w.Write([]byte(`{"version":"0.9.0","schema":42,"health":"ready","environments":1,"applications":2,"running":2,"checkedAt":1}`))
		case strings.HasSuffix(r.URL.Path, "/updates/check"):
			w.Write([]byte(`{"available":false,"version":"0.9.0"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer relay.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: relay.Certificate().Raw}))

	db, _ := openCountingStore(t)
	hub, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hub.CloseEvents)

	for i := 0; i < spokeCount; i++ {
		sp := state.FleetSpoke{
			Key:   fmt.Sprintf("spoke-%02d", i),
			Name:  fmt.Sprintf("Spoke %02d", i),
			URL:   relay.URL,
			CAPEM: caPEM,
		}
		if err := db.SetFleetSpoke("owner", sp, "fanout-token", true); err != nil {
			t.Fatal(err)
		}
	}
	sess := session{user: "owner", identity: state.Identity{Global: true}}

	t.Run("fleetOverview", func(t *testing.T) {
		maxInFlight.Store(0)
		queryCounter.Store(0)
		r := httptest.NewRequest("GET", "http://"+host+api+"fleet/overview", nil)
		w := httptest.NewRecorder()
		hub.fleetOverview(w, r, sess)
		queries := queryCounter.Load()
		peak := maxInFlight.Load()
		if w.Code != 200 {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		if queries != 1 {
			t.Fatalf("fleetOverview executed %d SQL queries, want 1", queries)
		}
		if peak < 2 || peak > maxFleetFanout {
			t.Fatalf("fleetOverview peak in-flight=%d, want in [2, %d]", peak, maxFleetFanout)
		}
		var statuses []fleet.SpokeStatus
		if err := json.Unmarshal(w.Body.Bytes(), &statuses); err != nil {
			t.Fatal(err)
		}
		if len(statuses) != spokeCount {
			t.Fatalf("got %d statuses, want %d", len(statuses), spokeCount)
		}
		for i, st := range statuses {
			wantKey := fmt.Sprintf("spoke-%02d", i)
			if st.Key != wantKey || !st.Online || st.Status == nil {
				t.Fatalf("status[%d] = %+v, want online %s", i, st, wantKey)
			}
		}
	})

	t.Run("fleetUpdateCheck", func(t *testing.T) {
		reverseKeys := make([]string, spokeCount)
		for i := 0; i < spokeCount; i++ {
			reverseKeys[i] = fmt.Sprintf("spoke-%02d", spokeCount-1-i)
		}
		payload, err := json.Marshal(map[string]any{"keys": reverseKeys})
		if err != nil {
			t.Fatal(err)
		}
		maxInFlight.Store(0)
		queryCounter.Store(0)
		r := httptest.NewRequest("POST", "http://"+host+api+"fleet/updates/check", strings.NewReader(string(payload)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		hub.fleetUpdateCheck(w, r, sess)
		queries := queryCounter.Load()
		peak := maxInFlight.Load()
		if w.Code != 200 {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		if queries != 1 {
			t.Fatalf("fleetUpdateCheck executed %d SQL queries, want 1", queries)
		}
		if peak < 2 || peak > maxFleetFanout {
			t.Fatalf("fleetUpdateCheck peak in-flight=%d, want in [2, %d]", peak, maxFleetFanout)
		}
		var results []fleetUpdateCheck
		if err := json.Unmarshal(w.Body.Bytes(), &results); err != nil {
			t.Fatal(err)
		}
		if len(results) != spokeCount {
			t.Fatalf("got %d results, want %d", len(results), spokeCount)
		}
		for i, res := range results {
			if res.Key != reverseKeys[i] || res.Result.Error != "" || res.Result.Version != "0.9.0" {
				t.Fatalf("result[%d] = %+v, want key=%s version=0.9.0", i, res, reverseKeys[i])
			}
		}
	})

	t.Run("fleetChecks", func(t *testing.T) {
		maxInFlight.Store(0)
		queryCounter.Store(0)
		checks := hub.fleetChecks(context.Background(), "owner")
		queries := queryCounter.Load()
		peak := maxInFlight.Load()
		if queries != 1 {
			t.Fatalf("fleetChecks executed %d SQL queries, want 1", queries)
		}
		if peak < 2 || peak > maxFleetFanout {
			t.Fatalf("fleetChecks peak in-flight=%d, want in [2, %d]", peak, maxFleetFanout)
		}
		if len(checks) != spokeCount {
			t.Fatalf("got %d checks, want %d", len(checks), spokeCount)
		}
		for i, c := range checks {
			wantName := fmt.Sprintf("Linked launcher · Spoke %02d", i)
			if c.Name != wantName || c.Status != "passed" {
				t.Fatalf("check[%d] = %+v, want passed %q", i, c, wantName)
			}
		}
	})
}

func TestFleetMissingCredentialAndCanceledContext(t *testing.T) {
	relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(fleet.HeaderKey) != "valid-token" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/node-status") {
			w.Write([]byte(`{"version":"0.9.0","schema":42,"health":"ready","environments":1,"applications":1,"running":1,"checkedAt":1}`))
			return
		}
		w.Write([]byte(`{"available":false,"version":"0.9.0"}`))
	}))
	defer relay.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: relay.Certificate().Raw}))

	db, dir := openCountingStore(t)
	hub, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hub.CloseEvents)

	for _, sp := range []state.FleetSpoke{
		{Key: "spoke-a", Name: "Spoke A", URL: relay.URL, CAPEM: caPEM},
		{Key: "spoke-b", Name: "Spoke B", URL: relay.URL, CAPEM: caPEM},
		{Key: "spoke-c", Name: "Spoke C", URL: relay.URL, CAPEM: caPEM},
	} {
		if err := db.SetFleetSpoke("owner", sp, "valid-token", true); err != nil {
			t.Fatal(err)
		}
	}

	rawDB, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec("DELETE FROM secrets WHERE scope='fleet-spoke' AND owner='spoke-b' AND field='credential'"); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.Exec("UPDATE secrets SET ciphertext=? WHERE scope='fleet-spoke' AND owner='spoke-c' AND field='credential'", []byte("corrupt")); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	rawDB.Close()

	sess := session{user: "owner", identity: state.Identity{Global: true}}

	// fleetOverview skips spokes without a valid credential.
	r := httptest.NewRequest("GET", "http://"+host+api+"fleet/overview", nil)
	w := httptest.NewRecorder()
	hub.fleetOverview(w, r, sess)
	if w.Code != 200 {
		t.Fatalf("overview status %d: %s", w.Code, w.Body.String())
	}
	var statuses []fleet.SpokeStatus
	if err := json.Unmarshal(w.Body.Bytes(), &statuses); err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 1 || statuses[0].Key != "spoke-a" || !statuses[0].Online {
		t.Fatalf("overview should only include valid spoke-a, got %+v", statuses)
	}

	// fleetChecks emits a failed diagnostic check for spokes without a valid credential.
	checks := hub.fleetChecks(context.Background(), "owner")
	if len(checks) != 3 {
		t.Fatalf("got %d checks, want 3", len(checks))
	}
	if checks[0].Name != "Linked launcher · Spoke A" || checks[0].Status != "passed" {
		t.Fatalf("check[0] = %+v, want passed", checks[0])
	}
	if checks[1].Name != "Linked launcher · Spoke B" || checks[1].Status != "failed" {
		t.Fatalf("check[1] = %+v, want failed", checks[1])
	}
	if checks[2].Name != "Linked launcher · Spoke C" || checks[2].Status != "failed" {
		t.Fatalf("check[2] = %+v, want failed", checks[2])
	}

	// fleetTargets returns state.ErrMissing (HTTP 404) for missing/corrupt credentials or unknown keys.
	for _, body := range []string{
		`{"keys":[]}`,
		`{"keys":["spoke-b"]}`,
		`{"keys":["spoke-c"]}`,
		`{"keys":["spoke-unknown"]}`,
	} {
		req := httptest.NewRequest("POST", "http://"+host+api+"fleet/updates/check", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		hub.fleetUpdateCheck(rec, req, sess)
		if rec.Code != 404 {
			t.Fatalf("body %s: status %d, want 404 (%s)", body, rec.Code, rec.Body.String())
		}
	}

	// fleetTargets validates keys length, duplicates, and envPattern before querying.
	tooMany := make([]string, 101)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("s-%03d", i)
	}
	tooManyJSON, _ := json.Marshal(map[string]any{"keys": tooMany})
	for _, body := range []string{
		`{"keys":["spoke-a","spoke-a"]}`,
		`{"keys":["BAD KEY"]}`,
		string(tooManyJSON),
	} {
		queryCounter.Store(0)
		req := httptest.NewRequest("POST", "http://"+host+api+"fleet/updates/check", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		hub.fleetUpdateCheck(rec, req, sess)
		if rec.Code != 400 {
			t.Fatalf("invalid body %s: status %d, want 400 (%s)", body, rec.Code, rec.Body.String())
		}
		if got := queryCounter.Load(); got != 0 {
			t.Fatalf("invalid keys should fail before querying DB, executed %d queries", got)
		}
	}

	// Canceled request context must still populate every result/check entry (no zero-value structs).
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	ovReq := httptest.NewRequest("GET", "http://"+host+api+"fleet/overview", nil).WithContext(canceledCtx)
	ovRec := httptest.NewRecorder()
	hub.fleetOverview(ovRec, ovReq, sess)
	if ovRec.Code != 200 {
		t.Fatalf("canceled overview status %d: %s", ovRec.Code, ovRec.Body.String())
	}
	statuses = nil
	if err := json.Unmarshal(ovRec.Body.Bytes(), &statuses); err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 1 || statuses[0].Key != "spoke-a" || statuses[0].Name != "Spoke A" || statuses[0].Online || statuses[0].Error == "" {
		t.Fatalf("canceled overview returned zero/invalid entry: %+v", statuses)
	}

	ucReq := httptest.NewRequest("POST", "http://"+host+api+"fleet/updates/check", strings.NewReader(`{"keys":["spoke-a"]}`)).WithContext(canceledCtx)
	ucReq.Header.Set("Content-Type", "application/json")
	ucRec := httptest.NewRecorder()
	hub.fleetUpdateCheck(ucRec, ucReq, sess)
	if ucRec.Code != 200 {
		t.Fatalf("canceled updateCheck status %d: %s", ucRec.Code, ucRec.Body.String())
	}
	var ucResults []fleetUpdateCheck
	if err := json.Unmarshal(ucRec.Body.Bytes(), &ucResults); err != nil {
		t.Fatal(err)
	}
	if len(ucResults) != 1 || ucResults[0].Key != "spoke-a" || ucResults[0].Name != "Spoke A" || ucResults[0].Result.Error == "" {
		t.Fatalf("canceled updateCheck returned zero/invalid entry: %+v", ucResults)
	}

	canceledChecks := hub.fleetChecks(canceledCtx, "owner")
	if len(canceledChecks) != 3 {
		t.Fatalf("canceled fleetChecks len=%d, want 3", len(canceledChecks))
	}
	for i, c := range canceledChecks {
		if c.Name == "" || c.Status != "failed" {
			t.Fatalf("canceled check[%d] = %+v, want non-empty failed check", i, c)
		}
	}
}

func BenchmarkFleetCustomCA(b *testing.B) {
	relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(fleet.HeaderKey) != "bench-token" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"version":"0.9.0","schema":42,"health":"ready","environments":1,"applications":1,"running":1,"checkedAt":1}`))
	}))
	defer relay.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: relay.Certificate().Raw}))

	db, err := state.Open(filepath.Join(b.TempDir(), "data"), "")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	hub, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
	if err != nil {
		b.Fatal(err)
	}
	defer hub.CloseEvents()
	sp := state.FleetSpoke{Key: "bench-spoke", Name: "Bench Spoke", URL: relay.URL, CAPEM: caPEM}
	if err := db.SetFleetSpoke("owner", sp, "bench-token", true); err != nil {
		b.Fatal(err)
	}

	b.Run("FleetClient", func(b *testing.B) {
		// Warm the spoke transport once before measuring steady-state requests.
		c, err := hub.fleetClient(sp, "bench-token", "owner")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := c.Status(context.Background()); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			client, err := hub.fleetClient(sp, "bench-token", "owner")
			if err != nil {
				b.Fatal(err)
			}
			if _, err := client.Status(context.Background()); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("FleetProxy", func(b *testing.B) {
		sess := session{user: "owner", identity: state.Identity{Global: true}}
		runProxy := func() {
			r := httptest.NewRequest("GET", "http://"+host+api+"fleet/proxy/bench-spoke/node-status", nil)
			r.SetPathValue("key", "bench-spoke")
			r.SetPathValue("path", "node-status")
			w := httptest.NewRecorder()
			hub.fleetProxy(w, r, sess)
			if w.Code != 200 {
				b.Fatalf("proxy status %d: %s", w.Code, w.Body.String())
			}
		}
		runProxy()
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			runProxy()
		}
	})
}

func setupFleetBench(b *testing.B, count int) (*Server, session) {
	b.Helper()
	relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(fleet.HeaderKey) != "bench-token" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"version":"0.9.0","schema":42,"health":"ready","environments":1,"applications":1,"running":1,"checkedAt":1}`))
	}))
	b.Cleanup(relay.Close)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: relay.Certificate().Raw}))

	db, _ := openCountingStore(b)
	hub, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(hub.CloseEvents)

	for i := 0; i < count; i++ {
		sp := state.FleetSpoke{
			Key:   fmt.Sprintf("spoke-%02d", i),
			Name:  fmt.Sprintf("Spoke %02d", i),
			URL:   relay.URL,
			CAPEM: caPEM,
		}
		if err := db.SetFleetSpoke("owner", sp, "bench-token", true); err != nil {
			b.Fatal(err)
		}
	}
	return hub, session{user: "owner", identity: state.Identity{Global: true}}
}

func BenchmarkFleetOverview(b *testing.B) {
	for _, count := range []int{25, 50} {
		b.Run(fmt.Sprintf("spokes=%d", count), func(b *testing.B) {
			hub, sess := setupFleetBench(b, count)
			runOverview := func() {
				r := httptest.NewRequest("GET", "http://"+host+api+"fleet/overview", nil)
				w := httptest.NewRecorder()
				hub.fleetOverview(w, r, sess)
				if w.Code != 200 {
					b.Fatalf("overview status %d: %s", w.Code, w.Body.String())
				}
			}
			// Warm spoke transports once before measuring steady-state polls.
			runOverview()
			queryCounter.Store(0)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				runOverview()
			}
			b.StopTimer()
			b.ReportMetric(float64(queryCounter.Load())/float64(b.N), "queries/op")
		})
	}
}

func BenchmarkFleetChecks(b *testing.B) {
	for _, count := range []int{25, 50} {
		b.Run(fmt.Sprintf("spokes=%d", count), func(b *testing.B) {
			hub, _ := setupFleetBench(b, count)
			// Warm spoke transports once before measuring steady-state diagnostics.
			if checks := hub.fleetChecks(context.Background(), "owner"); len(checks) != count {
				b.Fatalf("got %d checks, want %d", len(checks), count)
			}
			queryCounter.Store(0)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				checks := hub.fleetChecks(context.Background(), "owner")
				if len(checks) != count {
					b.Fatalf("got %d checks, want %d", len(checks), count)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(queryCounter.Load())/float64(b.N), "queries/op")
		})
	}
}

func seedFleetIncidents(tb testing.TB, dir string, resolvedCount, openCount int, oldestOpenCritical bool) {
	tb.Helper()
	raw, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		tb.Fatal(err)
	}
	defer raw.Close()

	now := time.Now().Truncate(time.Second).Unix()
	tx, err := raw.Begin()
	if err != nil {
		tb.Fatal(err)
	}
	stmt, err := tx.Prepare("INSERT INTO incidents(environment,app,reason,critical,opened,resolved,reminder) VALUES(?,?,?,?,?,?,?)")
	if err != nil {
		tx.Rollback()
		tb.Fatal(err)
	}
	for i := 0; i < resolvedCount; i++ {
		critical := 0
		if i%2 == 0 {
			critical = 1
		}
		if _, err := stmt.Exec("prod", fmt.Sprintf("resolved-%d", i), "Application health check failed", critical, now-1000, now-500, now); err != nil {
			stmt.Close()
			tx.Rollback()
			tb.Fatal(err)
		}
	}
	for i := 0; i < openCount; i++ {
		critical := 0
		if oldestOpenCritical && i == 0 {
			critical = 1
		}
		if _, err := stmt.Exec("prod", fmt.Sprintf("open-%04d", i), "Application health check failed", critical, now+int64(i), 0, now+3600); err != nil {
			stmt.Close()
			tx.Rollback()
			tb.Fatal(err)
		}
	}
	if err := stmt.Close(); err != nil {
		tx.Rollback()
		tb.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		tb.Fatal(err)
	}
}

func TestNodeStatusDataOpenIncidentSummary(t *testing.T) {
	t.Run("zero open with resolved critical history stays ready", func(t *testing.T) {
		db, dir := openCountingStore(t)
		srv, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.CloseEvents)

		seedFleetIncidents(t, dir, 25, 0, false)
		status, err := srv.nodeStatusData(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if status.Incidents != 0 || status.Health != "ready" {
			t.Fatalf("expected Incidents=0 Health=ready, got %+v", status)
		}
	})

	t.Run("205 open non-critical reports exact count and ready", func(t *testing.T) {
		db, dir := openCountingStore(t)
		srv, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.CloseEvents)

		seedFleetIncidents(t, dir, 50, 205, false)
		status, err := srv.nodeStatusData(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if status.Incidents != 205 || status.Health != "ready" {
			t.Fatalf("expected Incidents=205 Health=ready, got %+v", status)
		}
	})

	t.Run("205 open with only oldest critical reports exact count and degraded", func(t *testing.T) {
		db, dir := openCountingStore(t)
		srv, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.CloseEvents)

		seedFleetIncidents(t, dir, 50, 205, true)
		status, err := srv.nodeStatusData(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if status.Incidents != 205 || status.Health != "degraded" {
			t.Fatalf("expected Incidents=205 Health=degraded, got %+v", status)
		}
	})
}

func BenchmarkNodeStatusDataResolvedIncidents(b *testing.B) {
	for _, resolved := range []int{1000, 10000} {
		b.Run(fmt.Sprintf("resolved=%d", resolved), func(b *testing.B) {
			db, dir := openCountingStore(b)
			srv, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(srv.CloseEvents)

			seedFleetIncidents(b, dir, resolved, 2, true)
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				status, err := srv.nodeStatusData(ctx)
				if err != nil {
					b.Fatal(err)
				}
				if status.Incidents != 2 || status.Health != "degraded" {
					b.Fatalf("unexpected status: %+v", status)
				}
			}
		})
	}
}
