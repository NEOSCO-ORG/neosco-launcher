package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminAllowlistAPI(t *testing.T) {
	s, code := newServer(t)
	request(t, s, "access/allowlist", "", "", "", 401)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	var view struct{ Addresses []string }
	raw := request(t, s, "access/allowlist", "", owner, csrf, 200).Body.Bytes()
	if err := json.Unmarshal(raw, &view); err != nil || len(view.Addresses) != 2 {
		t.Fatal("default allowlist response", string(raw), err)
	}
	for _, body := range []string{`{"addresses":[]}`, `{"addresses":["bad"]}`, `{"addresses":["127.0.0.1/32"],"extra":true}`} {
		request(t, s, "access/allowlist", body, owner, csrf, 400)
	}
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"editor","password":%q,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	request(t, s, "access/allowlist", `{"addresses":["192.0.2.1/32"]}`, editor, editorCSRF, 403)
	request(t, s, "access/allowlist", `{"addresses":["192.0.2.1/32"]}`, owner, csrf, 204)
	request(t, s, "access/allowlist", "", owner, csrf, 403)
	r := httptest.NewRequest("GET", "http://"+host+api+"session", nil)
	r.RemoteAddr = "192.0.2.1:5555"
	r.Header.Set("Cookie", owner)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal("allowed remote address rejected", w.Code, w.Body.String())
	}
	if err := s.db.SetAdminAllowlist("owner", []string{"127.0.0.1/32", "::1/128"}); err != nil {
		t.Fatal(err)
	}
	request(t, s, "access/allowlist", "", owner, csrf, 200)
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"access.configure"`) {
		t.Fatal("allowlist change not audited", audit)
	}
}
