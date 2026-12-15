package alerts

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestTelegramPolling(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	creds := state.Account{Username: "owner", Salt: make([]byte, 16), Hash: make([]byte, 32)}
	check(db.Claim(creds))
	_, owner, err := db.Lookup("owner")
	check(err)
	_, err = db.CreateEnvironment("owner", "lab", "Lab")
	check(err)
	operator := state.Identity{Username: "alex", Roles: map[string]string{"lab": "operator"}}
	check(db.ConfigureUser("owner", operator, &creds, true))
	_, operator, err = db.Lookup("alex")
	check(err)
	token := "123:" + rand.Text()
	secret, _ := json.Marshal(Credentials{Token: token, Chat: "-100"})
	target := state.AlertTarget{Name: "notify", Kind: "telegram", Critical: true}
	check(db.ConfigureAlert("owner", "save", target, secret))
	check(db.SetReceiver(owner, "notify"))
	now := time.Now()
	check(db.Report(state.Incident{Critical: true, Reason: "Global restriction"}, true, now))
	check(db.Report(state.Incident{Environment: "lab", Reason: "Warning restriction"}, true, now))
	check(db.Report(state.Incident{Environment: "lab", App: "site", Critical: true, Reason: "Test failure"}, true, now))
	var updates []telegramUpdate
	var sent []string
	conflict := false
	mock := local(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.telegram.org" || req.Method != "POST" {
			t.Fatal("unexpected provider")
		}
		body := ""
		status := 200
		switch req.URL.Path {
		case "/bot" + token + "/getMe":
			body = `{"ok":true,"result":{"username":"example_bot","is_bot":true}}`
		case "/bot" + token + "/getUpdates":
			if conflict {
				status = 409
			}
			result, _ := json.Marshal(updates)
			body = `{"ok":true,"result":` + string(result) + "}"
		case "/bot" + token + "/sendMessage":
			var reply struct {
				Chat int64 `json:"chat_id"`
				Text string
			}
			check(json.NewDecoder(req.Body).Decode(&reply))
			if reply.Chat != 42 || strings.Contains(reply.Text, "restriction") || strings.Contains(reply.Text, token) {
				t.Fatal("leaked data")
			}
			sent = append(sent, reply.Text)
			body = `{"ok":true}`
		default:
			t.Fatal("unexpected request")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	poll := func() {
		t.Helper()
		r, err := db.Receiver()
		check(err)
		if !(Telegram{}).receive(t.Context(), db, mock, r, nil) {
			t.Fatal("poll failed")
		}
	}
	poll()
	code, err := db.TelegramCode(operator, false)
	check(err)
	makeUpdate := func(id int64, text string) telegramUpdate {
		var u telegramUpdate
		u.ID = id
		u.Message.Chat.ID = 42
		u.Message.From.ID = 42
		u.Message.Chat.Type = "private"
		u.Message.Date = time.Now().Unix()
		u.Message.Text = text
		return u
	}
	updates = []telegramUpdate{makeUpdate(1, "/pair "+code), makeUpdate(2, "/pair "+code), makeUpdate(3, "/pair "+code), makeUpdate(4, "/pair "+code), makeUpdate(5, "/pair "+code), makeUpdate(6, "/status"), makeUpdate(7, "/ack 1"), makeUpdate(8, "/ack 2"), makeUpdate(9, "/silence 3"), makeUpdate(10, "/ack 3"), makeUpdate(11, "/deploy all")}
	updates[0].Message.Chat.Type = "group"
	updates[1].Message.Date -= 600
	updates[2].Message.Forward = json.RawMessage("{}")
	updates[4].Message.Chat.ID = 44
	updates[4].Message.From.ID = 44
	poll()
	poll()
	if len(sent) != 6 || !strings.Contains(sent[0], "linked") || !strings.Contains(sent[1], "Test failure") || sent[2] != "Incident unavailable." || sent[3] != "Incident unavailable." || !strings.Contains(sent[4], "silenced") || !strings.Contains(sent[5], "acknowledged") {
		t.Fatal("unexpected responses", sent)
	}
	incidents, err := db.Incidents(owner)
	check(err)
	if len(incidents) != 3 || incidents[0].Acknowledged != "alex" || incidents[0].Muted <= now.Unix() || incidents[1].Acknowledged != "" || incidents[2].Acknowledged != "" {
		t.Fatal(incidents)
	}
	events, err := db.Audit()
	check(err)
	log := fmt.Sprint(events)
	if strings.Contains(log, token) || strings.Contains(log, code) || !strings.Contains(log, "telegram.acknowledge") {
		t.Fatal("audit")
	}
	receiver := Telegram{secret: rand.Text(), dashboard: "https://dashboard.example.test/console"}
	hook := receiver.handler(db, mock)
	send := func(id int64, secret string, want int) {
		payload, err := json.Marshal(makeUpdate(id, "/status"))
		check(err)
		req := httptest.NewRequest("POST", "http://localhost/telegram", strings.NewReader(string(payload)))
		req.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
		w := httptest.NewRecorder()
		hook.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatal("hook response", w.Code)
		}
	}
	send(12, "", 403)
	send(12, receiver.secret, 204)
	send(12, receiver.secret, 204)
	if len(sent) != 7 || !strings.Contains(sent[6], receiver.dashboard) {
		t.Fatal("webhook reply", sent)
	}
	operator.Disabled = true
	check(db.ConfigureUser("owner", operator, nil, false))
	send(13, receiver.secret, 204)
	updates = []telegramUpdate{makeUpdate(14, "/status")}
	poll()
	if len(sent) != 7 {
		t.Fatal("disabled user retained access")
	}
	old, err := db.Receiver()
	check(err)
	conflict = true
	if (Telegram{}).receive(t.Context(), db, mock, old, nil) {
		t.Fatal("missed conflict")
	}
	if _, err = db.Receiver(); err == nil {
		t.Fatal("conflicting receiver still running")
	}
	check(db.SetReceiver(owner, "notify"))
	check(db.ConfigureAlert("owner", "replace", target, secret))
	if _, err = db.ApplyTelegram(old, state.TelegramCommand{Update: 50}); err != state.ErrMissing {
		t.Fatal("stale update")
	}
	if _, err = db.Receiver(); err == nil {
		t.Fatal("receiver survived replacement")
	}
}

func TestPrivateCommands(t *testing.T) {
	now := time.Now()
	var u telegramUpdate
	u.Message.From.ID = 100
	u.Message.Chat.ID = 101
	u.Message.Chat.Type = "private"
	u.Message.Text = "/ack 1"
	u.Message.Date = now.Unix()
	if u.command("test", 0, now).Action != "" {
		t.Fatal("sender mismatch")
	}
	u.Message.Chat.ID = 100
	if u.command("test", 0, now).Action != "acknowledge" {
		t.Fatal("ack")
	}
	for _, text := range []string{"/ack 0", "/ack -1", "/ack", "/status all", "/start", "/reload", "/silence 3 4"} {
		u.Message.Text = text
		if u.command("test", 0, now).Action != "" {
			t.Fatal(text)
		}
	}
}

func TestWebhookConfiguration(t *testing.T) {
	for _, name := range []string{"NEOSCO_TELEGRAM_WEBHOOK_PORT", "NEOSCO_TELEGRAM_WEBHOOK_SECRET_FILE", "NEOSCO_TELEGRAM_DASHBOARD_URL"} {
		t.Setenv(name, "")
	}
	receiver, err := OpenTelegram(state.DefaultPortPlan())
	if err != nil || receiver.Webhook() || receiver.listener != nil {
		t.Fatal("unexpected listener", err)
	}
	t.Setenv("NEOSCO_TELEGRAM_DASHBOARD_URL", "https://example.test/dashboard?query=private")
	if _, err = OpenTelegram(state.DefaultPortPlan()); err == nil {
		t.Fatal("dashboard with query accepted")
	}
	t.Setenv("NEOSCO_TELEGRAM_DASHBOARD_URL", "https://example.test/dashboard")
	t.Setenv("NEOSCO_TELEGRAM_WEBHOOK_PORT", "20005")
	if _, err = OpenTelegram(state.DefaultPortPlan()); err == nil {
		t.Fatal("partial settings accepted")
	}
	file := filepath.Join(t.TempDir(), "secret")
	if err = os.WriteFile(file, []byte(rand.Text()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEOSCO_TELEGRAM_WEBHOOK_SECRET_FILE", file)
	if _, err = OpenTelegram(state.DefaultPortPlan()); err == nil {
		t.Fatal("reserved port accepted")
	}
	for i := 0; i < 10; i++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		listener.Close()
		if port >= 20000 && port < 30000 {
			continue
		}
		t.Setenv("NEOSCO_TELEGRAM_WEBHOOK_PORT", strconv.Itoa(port))
		receiver, err = OpenTelegram(state.DefaultPortPlan())
		if err != nil {
			continue
		}
		defer receiver.Close()
		if !receiver.Webhook() || !receiver.listener.Addr().(*net.TCPAddr).IP.IsLoopback() {
			t.Fatal("unexpected hook binding")
		}
		return
	}
	t.Fatal("no available port for loopback webhook")
}
