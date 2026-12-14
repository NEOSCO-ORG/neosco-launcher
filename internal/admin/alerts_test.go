package admin

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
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

func TestEmailDestination(t *testing.T) {
	s, code := newServer(t)
	user, csrf := signIn(t, s, "owner", rand.Text(), code)
	secret := rand.Text()
	payload := fmt.Sprintf(`{"action":"save","name":"notify","kind":"email","email":{"host":"smtp.example.test","port":465,"security":"tls","user":"mail-user","password":%q,"from":"sender@example.test","to":"reader@example.test"}}`, secret)
	request(t, s, "alerts", strings.Replace(payload, "tls", "off", 1), user, csrf, 400)
	request(t, s, "alerts", payload, user, csrf, 204)
	listed := request(t, s, "alerts", "", user, csrf, 200).Body.String() + request(t, s, "audit", "", user, csrf, 200).Body.String()
	if strings.Contains(listed, secret) || strings.Contains(listed, "example.test") || strings.Contains(listed, "mail-user") {
		t.Fatal("SMTP settings disclosed")
	}
	if err := s.db.RotateKey("owner"); err != nil {
		t.Fatal(err)
	}
	request(t, s, "alerts", `{"action":"test","name":"notify"}`, user, csrf, 204)
	d, err := s.db.NextDelivery(time.Now())
	if err != nil || d.Kind != "email" || !strings.Contains(string(d.Secret), secret) {
		t.Fatal("lost SMTP settings")
	}
}

func TestReceiverPermissions(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	token := "123:" + rand.Text()
	request(t, s, "alerts", fmt.Sprintf(`{"action":"save","name":"notify","kind":"telegram","token":%q,"chat":"-1001"}`, token), owner, csrf, 204)
	enable := `{"action":"enable","target":"notify"}`
	request(t, s, "telegram", enable, owner, csrf, 200)
	request(t, s, "telegram", `{"action":"code"}`, owner, csrf, 400)
	receiver, err := s.db.Receiver()
	if err != nil {
		t.Fatal(err)
	}
	receiver.Handle = "fixture_bot"
	if err = s.db.ReceiverStatus(receiver, "connected"); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"viewer", "operator"} {
		pass := rand.Text()
		request(t, s, "users", fmt.Sprintf(`{"username":%q,"password":%q,"create":true,"roles":{"lab":%q}}`, role, pass, role), owner, csrf, 204)
		user, auth := signIn(t, s, role, pass, "")
		request(t, s, "telegram", enable, user, auth, 403)
		request(t, s, "telegram", `{"action":"disable"}`, user, auth, 403)
		if role == "viewer" {
			request(t, s, "telegram", "", user, auth, 403)
			request(t, s, "telegram", `{"action":"code"}`, user, auth, 403)
			continue
		}
		var result struct{ Code string }
		res := request(t, s, "telegram", `{"action":"code"}`, user, auth, 200)
		if json.Unmarshal(res.Body.Bytes(), &result) != nil || len(result.Code) < 20 {
			t.Fatal("missing pairing code")
		}
		view := request(t, s, "telegram", "", user, auth, 200).Body.String()
		audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
		if strings.Contains(view, "notify") || strings.Contains(view+audit, token) || strings.Contains(view+audit, result.Code) {
			t.Fatal("sensitive settings exposed")
		}
		request(t, s, "telegram", `{"action":"unlink"}`, user, auth, 200)
	}
	request(t, s, "telegram", `{"action":"disable"}`, owner, csrf, 200)
	if _, err = s.db.Receiver(); err != sql.ErrNoRows {
		t.Fatal("still enabled")
	}
}
