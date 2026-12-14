package admin

import (
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
)

func TestWindowAuthorization(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"key":"lab","name":"Lab"}`, owner, csrf, 201)
	host, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(host)
	path := "environments/lab/maintenance"
	now := time.Now().Unix()
	body := fmt.Sprintf(`{"action":"schedule","all":true,"starts":%d,"ends":%d}`, now+20, now+3600)
	for _, role := range []string{"viewer", "operator"} {
		pass := rand.Text()
		request(t, s, "users", fmt.Sprintf(`{"username":%q,"password":%q,"create":true,"roles":{"lab":%q}}`, role, pass, role), owner, csrf, 204)
		user, token := signIn(t, s, role, pass, "")
		request(t, s, "environments/other/maintenance", body, user, token, 403)
		if role == "viewer" {
			request(t, s, path, body, user, token, 403)
			continue
		}
		request(t, s, path, body, user, token, 204)
		id := host.Windows("lab")[0].ID
		request(t, s, path, fmt.Sprintf(`{"action":"override","id":%q}`, id), user, token, 403)
		request(t, s, path, fmt.Sprintf(`{"action":"cancel","id":%q}`, id), user, token, 204)
	}
}
