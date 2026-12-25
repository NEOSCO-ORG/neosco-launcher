package admin

import (
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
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
	hub.mu.Lock()
	var sessionID string
	for id := range hub.sessions {
		sessionID = id
	}
	hub.mu.Unlock()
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
