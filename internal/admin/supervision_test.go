package admin

import (
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestRecoveryAccessAndIncident(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"admin","password":%q,"create":true,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	scoped, token := signIn(t, s, "admin", pass, "")
	cfg := state.Config{Kind: "process", Path: "test", Health: "/"}
	if err = s.db.ConfigureApp("owner", "lab", "service", cfg, true); err != nil {
		t.Fatal(err)
	}
	logs := "environments/lab/apps/service/logging"
	policy := `{"sizeMiB":8,"retain":2,"compress":true}`
	request(t, s, logs, policy, scoped, token, 403)
	request(t, s, logs, `{"sizeMiB":1,"retain":51}`, owner, csrf, 400)
	request(t, s, logs, policy, owner, csrf, 204)
	apps, err := s.db.Applications("lab")
	if err != nil || apps[0].Desired.LogPolicy().Retain != 2 || apps[0].Desired.Health != "/" {
		t.Fatal("logging settings", err)
	}
	path := "environments/lab/apps/service/supervision"
	body := `{"startup":"always","crash":true,"backoff":20,"failures":3,"limit":2}`
	request(t, s, path, body, scoped, token, 403)
	request(t, s, path, `{"backoff":5,"failures":2,"limit":3,"stopSeconds":121}`, owner, csrf, 400)
	request(t, s, path, `{"backoff":5,"failures":2,"limit":3,"stopSignal":"KILL"}`, owner, csrf, 400)
	request(t, s, path, `{"backoff":5,"failures":2,"limit":3,"startup":"boot"}`, owner, csrf, 400)
	request(t, s, path, `{"crash":true,"backoff":0,"failures":3,"limit":2}`, owner, csrf, 400)
	request(t, s, path, body, owner, csrf, 204)
	apps, err = s.db.Applications("lab")
	if err != nil || apps[0].Supervision.StartupMode() != "always" {
		t.Fatal("startup mode not saved", apps, err)
	}
	app := state.Application{Environment: "lab", Key: "service", Active: &cfg, Recovery: state.Recovery{Attempts: 2, Blocked: true}}
	if err = s.db.Transition("owner", app, "start"); err != nil {
		t.Fatal(err)
	}
	if err = s.db.SaveRecovery(app, "crash-loop"); err != nil {
		t.Fatal(err)
	}
	check := func(open bool) {
		t.Helper()
		s.checkIncidents(t.Context(), time.Now())
		list, err := s.db.Incidents(state.Identity{Global: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range list {
			if item.Reason == "Process restart limit reached" && item.Critical && item.App == "service" && (item.Resolved == 0) == open {
				return
			}
		}
		t.Fatal("unexpected incident status", list)
	}
	check(true)
	request(t, s, path, body, owner, csrf, 204)
	check(false)
}
