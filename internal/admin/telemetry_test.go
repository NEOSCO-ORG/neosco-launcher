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
	body := fmt.Sprintf(`{"action":"enable","settings":{"endpoint":"https://collector.example.test/confidential-path","token":%q,"level":"info","sample":25}}`, token)
	request(t, s, "telemetry", strings.Replace(body, "https:", "http:", 1), owner, csrf, 400)
	on := request(t, s, "telemetry", body, owner, csrf, 200)
	status := request(t, s, "telemetry", "", owner, csrf, 200)
	audit := request(t, s, "audit", "", owner, csrf, 200)
	result := on.Body.String() + status.Body.String() + audit.Body.String()
	if strings.Contains(result, token) || strings.Contains(result, "confidential-path") || !strings.Contains(result, `"host":"collector.example.test"`) || !strings.Contains(result, `"enabled":true`) {
		t.Fatal("unsafe configuration")
	}
	request(t, s, "telemetry", `{"action":"test"}`, viewer, auth, 403)
	request(t, s, "telemetry", `{"action":"pause"}`, owner, csrf, 200)
	h.Telemetry.Load(s.db)
	if status := h.Telemetry.Status(); status.Enabled || !status.Paused || !status.Authenticated {
		t.Fatal("paused settings lost")
	}
	request(t, s, "telemetry", `{"action":"test"}`, owner, csrf, 422)
	request(t, s, "telemetry", `{"action":"resume"}`, owner, csrf, 200)
	if !h.Telemetry.Status().Enabled {
		t.Fatal("resume failed")
	}
	request(t, s, "telemetry", `{"action":"disable"}`, owner, csrf, 200)
	if h.Telemetry.Status().Enabled {
		t.Fatal("still enabled")
	}
}

func TestBrowserRUMEndpoint(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	request(t, s, "rum", "", "", "", 401)
	config := request(t, s, "rum", "", owner, csrf, 200)
	if strings.Contains(config.Body.String(), "true") {
		t.Fatal("RUM enabled by default", config.Body.String())
	}
	body := `{"action":"enable","settings":{"endpoint":"https://collector.example.test","token":"aW5mb0BleGFtcGxlLnRlc3Q6dG9rZW4=","auth":"basic","level":"info","sample":25,"rum":true}}`
	enabled := request(t, s, "telemetry", body, owner, csrf, 200)
	if !strings.Contains(enabled.Body.String(), `"rum":true`) || !strings.Contains(enabled.Body.String(), `"auth":"basic"`) {
		t.Fatal("RUM status missing", enabled.Body.String())
	}
	config = request(t, s, "rum", "", owner, csrf, 200)
	if !strings.Contains(config.Body.String(), `"enabled":true`) || strings.Contains(config.Body.String(), "aW5mb") {
		t.Fatal("RUM config response", config.Body.String())
	}
	before := s.events.next
	request(t, s, "rum", `{"session":"short","events":[]}`, owner, csrf, 204)
	request(t, s, "rum", `{"session":"session-123","events":[{"kind":"pageview","name":"/neosco-launcher/environments"}]}`, owner, csrf, 204)
	if s.events.next != before {
		t.Fatal("browser RUM published a mutation event")
	}
	request(t, s, "rum", `{"session":"session-123","events":[{"kind":"bad","name":"/"}]}`, owner, csrf, 400)
}
