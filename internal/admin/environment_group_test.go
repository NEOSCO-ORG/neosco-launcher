package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestEnvironmentGroupAPI(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	w := request(t, s, "environments", `{"name":"Lab","key":"lab","group":" Team A "}`, owner, csrf, 201)
	var env struct{ Group string }
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || env.Group != "Team A" {
		t.Fatal("created group", w.Body.String(), err)
	}
	request(t, s, "environments", fmt.Sprintf(`{"name":"Bad","key":"bad","group":%q}`, strings.Repeat("x", 41)), owner, csrf, 400)
	request(t, s, "environments", `{"name":"Bad","key":"bad","group":"line\nbreak"}`, owner, csrf, 400)
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"editor","password":%q,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	request(t, s, "environments/lab/rename", `{"name":"Renamed"}`, editor, editorCSRF, 204)
	request(t, s, "environments/lab/rename", `{"name":"Renamed","group":"Team B"}`, editor, editorCSRF, 403)
	overview := request(t, s, "overview", "", owner, csrf, 200).Body.String()
	if !strings.Contains(overview, `"group":"Team A"`) || !strings.Contains(overview, `"name":"Renamed"`) {
		t.Fatal("rename cleared group", overview)
	}
	request(t, s, "environments/lab/rename", `{"name":"Renamed","group":"Team B"}`, owner, csrf, 204)
	overview = request(t, s, "overview", "", owner, csrf, 200).Body.String()
	if !strings.Contains(overview, `"group":"Team B"`) {
		t.Fatal("group not updated", overview)
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"environment.configure"`) || !strings.Contains(audit, `"target":"lab"`) {
		t.Fatal("group change not audited", audit)
	}
}
