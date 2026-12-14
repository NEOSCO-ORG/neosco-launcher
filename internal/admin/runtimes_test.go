package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestRuntimeSelection(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	old := state.Config{Kind: "process", Path: "previous", Args: []string{"{release}/service.js"}, Health: "/ready", Package: "release-example", Release: &state.Release{Version: "1.0"}}
	if err = s.db.ConfigureApp("owner", "lab", "service", old, true); err != nil {
		t.Fatal(err)
	}
	app := state.Application{Environment: "lab", Key: "service", Active: &old}
	if err = s.db.Transition("owner", app, "start"); err != nil {
		t.Fatal(err)
	}
	path := "environments/lab/apps/service/runtime"
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"path": exe})
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"admin","password":%q,"create":true,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	scoped, token := signIn(t, s, "admin", pass, "")
	request(t, s, "runtimes", "", scoped, token, 403)
	request(t, s, "runtimes", `{"action":"install"}`, scoped, token, 403)
	request(t, s, "runtimes", `{"action":"install","name":"node","version":"24.11.1"}`, owner, csrf, 400)
	request(t, s, "runtimes", `{"action":"inspect","name":"node","version":"invalid"}`, owner, csrf, 422)
	request(t, s, path, string(body), scoped, token, 403)
	request(t, s, "runtimes", "", owner, csrf, 200)
	request(t, s, path, `{"path":"relative"}`, owner, csrf, 400)
	request(t, s, path, string(body), owner, csrf, 204)
	list, err := s.db.Applications("lab")
	if err != nil || len(list) != 1 {
		t.Fatal(err)
	}
	a := list[0]
	if a.Active.Path != old.Path || a.Desired.Path != exe || a.Desired.Release.Version != "1.0" || a.Desired.Health != "/ready" || a.Desired.Package != old.Package {
		t.Fatal("unexpected change")
	}
}
