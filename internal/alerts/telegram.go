package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type telegramUpdate struct {
	ID      int64 `json:"update_id"`
	Message struct {
		Date int64
		Text string
		Chat struct {
			ID   int64
			Type string
		}
		From struct {
			ID  int64
			Bot bool `json:"is_bot"`
		}
		Forward  json.RawMessage `json:"forward_origin,omitempty"`
		Via      json.RawMessage `json:"via_bot,omitempty"`
		Business string          `json:"business_connection_id"`
	}
}

func (u telegramUpdate) command(token string, started int64, now time.Time) state.TelegramCommand {
	c := state.TelegramCommand{Update: u.ID}
	m := u.Message
	if m.Chat.Type != "private" || m.From.Bot || m.Chat.ID <= 0 || m.Chat.ID != m.From.ID || m.Forward != nil || m.Via != nil || m.Business != "" || m.Date < started || m.Date < now.Unix()-300 || m.Date > now.Unix()+30 || len(m.Text) > 128 {
		return c
	}
	pieces := strings.Fields(m.Text)
	if len(pieces) == 1 && pieces[0] == "/status" {
		c.Action = "status"
	}
	if len(pieces) == 2 {
		switch pieces[0] {
		case "/pair":
			c.Action, c.Code = "pair", pieces[1]
		case "/ack", "/silence":
			n, err := strconv.ParseInt(strings.TrimPrefix(pieces[1], "#"), 10, 64)
			if err != nil || n < 1 {
				return c
			}
			c.Action, c.Incident = "acknowledge", n
			if pieces[0] == "/silence" {
				c.Action = "silence"
			}
		}
	}
	if c.Action != "" {
		mac := hmac.New(sha256.New, []byte(token))
		mac.Write([]byte("telegram-sender:" + strconv.FormatInt(m.From.ID, 10)))
		c.Sender = mac.Sum(nil)
	}
	return c
}

type telegramClient struct {
	transport http.RoundTripper
	token     string
}

func (t telegramClient) call(ctx context.Context, method string, input, result any) string {
	body, err := json.Marshal(input)
	if err != nil {
		return "unavailable"
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://api.telegram.org/bot"+t.token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return "unavailable"
	}
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Transport: t.transport, Timeout: 18 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return "unavailable"
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 409:
		return "conflict"
	case 401, 403, 404:
		return "unauthorized"
	case 200:
		var response struct {
			OK     bool
			Result json.RawMessage
		}
		if json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&response) == nil && response.OK && (result == nil || json.Unmarshal(response.Result, result) == nil) {
			return "connected"
		}
	}
	return "unavailable"
}

var telegramName = regexp.MustCompile(`^[A-Za-z0-9_]{5,32}$`)

func (receiver Telegram) receive(ctx context.Context, db *state.Store, transport http.RoundTripper, r state.Receiver, incoming *telegramUpdate) bool {
	var c Credentials
	if json.Unmarshal(r.Secret, &c) != nil || !c.Valid("telegram") {
		db.ReceiverStatus(r, "unauthorized")
		return false
	}
	client := telegramClient{transport, c.Token}
	if r.Handle == "" {
		var me struct {
			Username string
			Bot      bool `json:"is_bot"`
		}
		status := client.call(ctx, "getMe", struct{}{}, &me)
		if status != "connected" || !me.Bot || !telegramName.MatchString(me.Username) {
			if status == "connected" {
				status = "unauthorized"
			}
			db.ReceiverStatus(r, status)
			return false
		}
		r.Handle = me.Username
	}
	var updates []telegramUpdate
	status := "connected"
	if receiver.Webhook() {
		if incoming != nil {
			updates = []telegramUpdate{*incoming}
		}
	} else {
		status = client.call(ctx, "getUpdates", map[string]any{"offset": r.Cursor, "timeout": 12, "limit": 20, "allowed_updates": []string{"message"}}, &updates)
	}
	if ctx.Err() != nil || db.ReceiverStatus(r, status) != nil || status != "connected" {
		return false
	}
	for _, u := range updates {
		if u.ID < r.Cursor || u.ID < 1 {
			continue
		}
		cmd := u.command(c.Token, r.Started, time.Now())
		reply, err := db.ApplyTelegram(r, cmd)
		if err != nil {
			return false
		}
		if reply != "" {
			if cmd.Action == "status" && receiver.dashboard != "" {
				reply += "\nDashboard: " + receiver.dashboard
			}
			if client.call(ctx, "sendMessage", map[string]any{"chat_id": u.Message.Chat.ID, "text": reply, "protect_content": true, "link_preview_options": map[string]bool{"is_disabled": true}}, nil) != "connected" {
				db.ReceiverStatus(r, "reply-failed")
				return false
			}
		}
	}
	return true
}

// Only one receiver owns the delivery cursor. Sending alerts is independent.
func (receiver Telegram) Run(ctx context.Context, db *state.Store, transport http.RoundTripper) {
	if receiver.Webhook() {
		server := &http.Server{Handler: receiver.handler(db, transport), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, BaseContext: func(net.Listener) context.Context { return ctx }}
		done := make(chan struct{})
		go func() { defer close(done); _ = server.Serve(receiver.listener) }()
		defer func() {
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if server.Shutdown(shutdown) != nil {
				_ = server.Close()
			}
			<-done
		}()
	}
	for ctx.Err() == nil {
		delay := 3 * time.Second
		if r, err := db.Receiver(); err == nil {
			if receiver.Webhook() && r.Handle != "" {
				delay = 3 * time.Second
			} else if receiver.receive(ctx, db, transport, r, nil) {
				if !receiver.Webhook() {
					delay = 250 * time.Millisecond
				}
			} else {
				delay = 15 * time.Second
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
