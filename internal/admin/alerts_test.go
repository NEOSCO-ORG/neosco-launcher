package admin

import (
	"crypto/rand"
	"database/sql"
	"fmt"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"strings"
	"testing"
	"time"
)

func TestIncidentWorkflow(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"operator","password":%q,"create":true,"roles":{"lab":"operator"}}`, pass), owner, csrf, 204)
	user, token := signIn(t, s, "operator", pass, "")
	request(t, s, "alerts", "", user, token, 403)
	request(t, s, "alerts", "{}", user, token, 403)
	secret := "123:" + rand.Text()
	call := func(data string, want int) string {
		return request(t, s, "alerts", data, owner, csrf, want).Body.String()
	}
	call(`{"action":"save","name":"notify","kind":"discord","url":"http://example.test/"}`, 400)
	call(fmt.Sprintf(`{"action":"save","name":"notify","kind":"telegram","token":%q,"chat":"-1212","environment":"lab","critical":true}`, secret), 204)
	call(fmt.Sprintf(`{"action":"save","name":"notify","kind":"telegram","token":%q,"chat":"-1212","environment":"lab","critical":true}`, secret), 409)
	if body := call("", 200) + request(t, s, "audit", "", owner, csrf, 200).Body.String(); strings.Contains(body, secret) || strings.Contains(body, "-1212") {
		t.Fatal("credentials leaked")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(s.db.RotateKey("owner"))
	now := time.Now()
	take := func(want string, ok bool) {
		t.Helper()
		d, err := s.db.NextDelivery(now)
		if want == "" {
			if err != sql.ErrNoRows {
				t.Fatal("unexpected delivery", d.Event, err)
			}
			return
		}
		if err != nil || d.Event != want || !strings.Contains(string(d.Secret), secret) {
			t.Fatal("delivery", d.Event, err)
		}
		check(s.db.FinishDelivery(d, ok, now))
	}
	call(`{"action":"test","name":"notify"}`, 204)
	take("test", false)
	take("", false)
	if !strings.Contains(call("", 200), "failed") {
		t.Fatal("no failed status")
	}
	now = now.Add(time.Minute)
	take("test", true)
	check(s.db.Report(state.Incident{Reason: "Other", Critical: true}, true, now))
	check(s.db.Report(state.Incident{Environment: "lab", Reason: "Warning"}, true, now))
	take("", false)
	s.reportBackup("lab", "test", true, true)
	s.reportBackup("lab", "test", true, true)
	take("opened", true)
	take("", false)
	if body := request(t, s, "incidents", "", user, token, 200).Body.String(); strings.Contains(body, "Other") || !strings.Contains(body, "Scheduled") {
		t.Fatal("scope")
	}
	request(t, s, "incidents", `{"id":1,"environment":"","action":"acknowledge"}`, user, token, 403)
	request(t, s, "incidents", `{"id":1,"environment":"lab","action":"acknowledge"}`, user, token, 404)
	request(t, s, "incidents", `{"id":3,"environment":"lab","action":"silence"}`, user, token, 204)
	check(s.db.Remind(now))
	take("", false)
	now = now.Add(2 * time.Hour)
	check(s.db.Remind(now))
	take("reminder", true)
	request(t, s, "incidents", `{"id":3,"environment":"lab","action":"acknowledge"}`, user, token, 204)
	check(s.db.Remind(now.Add(2 * time.Hour)))
	take("", false)
	s.reportBackup("lab", "test", true, false)
	take("recovered", true)
	call(`{"action":"test","name":"notify"}`, 204)
	call(`{"action":"remove","name":"notify"}`, 204)
	take("", false)
}
