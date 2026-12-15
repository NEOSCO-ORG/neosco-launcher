package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestLauncherLoggingAPI(t *testing.T) {
	s, code := newServer(t)
	request(t, s, "logging", "", "", "", 401)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	var view map[string]string
	raw := request(t, s, "logging", "", owner, csrf, 200).Body.Bytes()
	if err := json.Unmarshal(raw, &view); err != nil || view["level"] != "info" || view["file"] != filepath.Join(s.db.DataDir(), "logs", "launcher.log") {
		t.Fatal("default logging view", string(raw), err)
	}
	for _, body := range []string{`{"level":"trace"}`, `{"level":"debug","extra":true}`, `{}`} {
		request(t, s, "logging", body, owner, csrf, 400)
	}
	request(t, s, "logging", `{"level":"debug"}`, owner, csrf, 204)
	raw = request(t, s, "logging", "", owner, csrf, 200).Body.Bytes()
	if err := json.Unmarshal(raw, &view); err != nil || view["level"] != "debug" {
		t.Fatal("updated logging view", string(raw), err)
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"logging.level"`) || !strings.Contains(audit, `"target":"debug"`) {
		t.Fatal("log level change not audited", audit)
	}
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"editor","password":%q,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	request(t, s, "logging", "", editor, editorCSRF, 403)
	request(t, s, "logging", `{"level":"warn"}`, editor, editorCSRF, 403)
	request(t, s, "logging", `{"level":"info"}`, owner, csrf, 204)
}
