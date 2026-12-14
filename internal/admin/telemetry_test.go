package admin

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
)

func TestTelemetrySettings(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"reader","password":%q,"create":true,"roles":{}}`, pass), owner, csrf, 204)
	viewer, auth := signIn(t, s, "reader", pass, "")
	request(t, s, "telemetry", "", viewer, auth, 403)
	request(t, s, "telemetry", `{"action":"disable"}`, viewer, auth, 403)
	token := rand.Text()
	body := fmt.Sprintf(`{"action":"enable","settings":{"endpoint":"https://collector.example.test","token":%q,"level":"info","sample":25}}`, token)
	request(t, s, "telemetry", strings.Replace(body, "https:", "http:", 1), owner, csrf, 400)
	on := request(t, s, "telemetry", body, owner, csrf, 200)
	status := request(t, s, "telemetry", "", owner, csrf, 200)
	audit := request(t, s, "audit", "", owner, csrf, 200)
	result := on.Body.String() + status.Body.String() + audit.Body.String()
	if strings.Contains(result, token) || strings.Contains(result, "collector.example.test") || !strings.Contains(result, `"enabled":true`) {
		t.Fatal("unsafe configuration")
	}
	request(t, s, "telemetry", `{"action":"disable"}`, owner, csrf, 200)
	if h.Telemetry.Status().Enabled {
		t.Fatal("still enabled")
	}
}
