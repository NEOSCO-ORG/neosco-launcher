package traffic

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestPolicyInheritanceAndRecovery(t *testing.T) {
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
	edit := func(env, app, action, raw string, want error) View {
		t.Helper()
		req := Input{Action: "inspect", Environment: env, App: app}
		old, err := e.Edit("owner", req)
		if err != nil {
			t.Fatal(err)
		}
		req.Action = action
		req.Sample = &Sample{Address: "192.0.2.5", Path: "/report", Method: "POST"}
		req.Revision = old.Revision
		if err = json.Unmarshal([]byte(raw), &req.Settings); err != nil {
			t.Fatal(err)
		}
		view, err := e.Edit("owner", req)
		if err != want {
			t.Fatalf("got %v want %v", err, want)
		}
		return view
	}
	base := edit("", "", "save", `{"methods":["GET"],"bodyBytes":40,"deny":["192.0.2.0/24"]}`, nil)
	if base.Decision != "address restriction" || len(base.Routes) != 3 {
		t.Fatal(base)
	}
	edit("lab", "", "save", `{"deny":[]}`, nil)
	before := edit("lab", "one", "preview", `{"methods":[]}`, nil)
	if before.Decision != "allowed" || before.Warning == "" || e.lookup("lab", "one").Methods[0] != "GET" {
		t.Fatal(before)
	}
	edit("lab", "one", "save", `{"methods":["POST"]}`, nil)
	if e.lookup("lab", "one").BodyBytes != 40 || e.lookup("lab", "two").Methods[0] != "GET" {
		t.Fatal("scope leak")
	}
	if _, err = e.Edit("owner", Input{Environment: "lab", App: "one", Revision: before.Revision, Settings: Patch{}, Action: "save"}); err != ErrRevision {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"trusted":[]}`, `{"requireProxy":false}`, `{"paths":["regex:["]}`, `{"urlBytes":0}`, `{"deny":["bad"]}`, `{"methods":null}`, `{"unknown":true}`} {
		edit("lab", "one", "save", raw, ErrPolicy)
	}
	if e.lookup("lab", "one").Methods[0] != "POST" {
		t.Fatal("failed edit changed policy")
	}
	view := edit("lab", "one", "save", "{}", nil)
	if view.Decision != "method restriction" {
		t.Fatal(view)
	}
	if err = db.SavePolicy("owner", "lab/one", "broken"); err != nil {
		t.Fatal(err)
	}
	e, err = New(db)
	if err != nil || !e.lookup("lab", "one").Invalid || e.lookup("lab", "two").Invalid {
		t.Fatal("bad policy isolation", err)
	}
	if edit("lab", "one", "save", "{}", nil).Invalid {
		t.Fatal("repair failed")
	}
	audit, err := db.Audit()
	if err != nil || len(audit) < 6 || audit[0].Action != "traffic.configure" {
		t.Fatal("missing audit")
	}
}

func TestPublicAdmission(t *testing.T) {
	e := &Engine{cache: map[string]*policy{}, layers: map[string]string{"*": `{"trusted":["10.0.0.0/8"],"deny":["192.0.2.1"],"methods":["GET"],"paths":["prefix:/hidden","glob:/*.tmp","regex:^/test[0-9]+$"],"bodyBytes":30,"urlBytes":128}`}}
	for _, tc := range []struct {
		peer, forward, method, path string
		size                        int64
		want                        int
	}{
		{"192.0.2.1", "192.0.2.2", "GET", "", 0, 403},
		{"10.1.0.2", "192.0.2.2, 192.0.2.1, 10.1.0.1", "GET", "", 0, 403},
		{"10.1.0.2", "bad", "GET", "", 0, 403},
		{"10.1.0.2", "192.0.2.2", "GET", "", 0, 200},
		{"192.0.2.2", "192.0.2.1", "GET", "", 0, 200},
		{"192.0.2.2", "", "POST", "", 0, 405},
		{"192.0.2.2", "", "GET", "", 31, 413},
		{"192.0.2.2", "", "GET", "", -1, 200},
		{"192.0.2.2", "", "GET", "hidden/file", 0, 403},
		{"192.0.2.2", "", "GET", "a.tmp", 0, 403},
		{"192.0.2.2", "", "GET", "test2", 0, 403},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, "/"+tc.path, nil)
		r.RemoteAddr = tc.peer + ":123"
		r.Header.Set("X-Forwarded-For", tc.forward)
		r.ContentLength = tc.size
		ok := allowedRequest(e, w, r, "lab", "site", tc.path)
		if ok != (tc.want == 200) || w.Code != tc.want {
			t.Fatal(tc, w.Code)
		}
		if ok && (r.RemoteAddr != "192.0.2.2:123" || r.Header.Get("X-Forwarded-For") != "") {
			t.Fatal("incorrect forwarding")
		}
	}
	var l limiter
	p := &policy{Settings: Settings{PerMinute: 1}, rateScope: "lab"}
	w := httptest.NewRecorder()
	now := time.Unix(123, 0)
	ip := netip.MustParseAddr("192.0.2.3")
	if l.charge(w, p, ip, now, "lab/site", "/") != "" || l.charge(w, p, ip, now, "lab/site", "/") == "" || w.Header().Get("Retry-After") != "60" || l.charge(w, p, ip, now.Add(time.Minute), "lab/site", "/") != "" {
		t.Fatal("rate window")
	}

	// Default global BodyBytes is 10 MiB and chunked requests are bounded via streaming MaxBytesReader.
	if got := defaults().BodyBytes; got != 10<<20 {
		t.Fatalf("expected default BodyBytes=10MiB, got %d", got)
	}
	chunkEngine := &Engine{cache: map[string]*policy{}, layers: map[string]string{"*": `{"bodyBytes":30,"waf":"block"}`}}
	// Chunked text body within limit is admitted and replayed intact.
	rSmall := httptest.NewRequest("POST", "/upload", io.NopCloser(strings.NewReader("within-limit")))
	rSmall.ContentLength = -1
	rSmall.TransferEncoding = []string{"chunked"}
	rSmall.Header.Set("Content-Type", "text/plain")
	wSmall := httptest.NewRecorder()
	if !allowedRequest(chunkEngine, wSmall, rSmall, "lab", "site", "upload") || wSmall.Code != 200 {
		t.Fatalf("expected chunked request within bodyBytes to succeed, got %d", wSmall.Code)
	}
	replayed, err := io.ReadAll(rSmall.Body)
	if err != nil || string(replayed) != "within-limit" {
		t.Fatalf("chunked body replay mismatch: %q err=%v", string(replayed), err)
	}
	// Chunked text body exceeding BodyBytes is rejected with HTTP 413 during inspection.
	rLarge := httptest.NewRequest("POST", "/upload", io.NopCloser(strings.NewReader(strings.Repeat("x", 40))))
	rLarge.ContentLength = -1
	rLarge.TransferEncoding = []string{"chunked"}
	rLarge.Header.Set("Content-Type", "text/plain")
	wLarge := httptest.NewRecorder()
	if allowedRequest(chunkEngine, wLarge, rLarge, "lab", "site", "upload") || wLarge.Code != 413 {
		t.Fatalf("expected oversized chunked text request to return 413, got %d", wLarge.Code)
	}
	// Chunked binary upload exceeding BodyBytes fails with *http.MaxBytesError when streamed upstream.
	rBin := httptest.NewRequest("POST", "/upload", io.NopCloser(strings.NewReader(strings.Repeat("b", 40))))
	rBin.ContentLength = -1
	rBin.TransferEncoding = []string{"chunked"}
	rBin.Header.Set("Content-Type", "application/octet-stream")
	wBin := httptest.NewRecorder()
	if !allowedRequest(chunkEngine, wBin, rBin, "lab", "site", "upload") || wBin.Code != 200 {
		t.Fatalf("expected binary chunked request to pass admission before streaming, got %d", wBin.Code)
	}
	var maxBytesErr *http.MaxBytesError
	if _, err := io.ReadAll(rBin.Body); !errors.As(err, &maxBytesErr) {
		t.Fatalf("expected *http.MaxBytesError on oversized binary stream, got %v", err)
	}
}
