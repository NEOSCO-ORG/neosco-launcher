// Package alerts delivers small incident summaries without diagnostic data.
package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type Credentials struct {
	Email *Email `json:"email,omitempty"`
	URL   string `json:"url"`
	Token string `json:"token"`
	Chat  string `json:"chat"`
}

var chat = regexp.MustCompile(`^-?[1-9][0-9]{0,18}$`)
var bot = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]{20,128}$`)

func (c Credentials) Valid(kind string) bool {
	if kind == "email" {
		return c.Email != nil && c.Email.valid() && c.URL == "" && c.Token == "" && c.Chat == ""
	}
	if c.Email != nil {
		return false
	}
	if kind == "telegram" {
		return bot.MatchString(c.Token) && chat.MatchString(c.Chat) && c.URL == ""
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || c.Chat != "" {
		return false
	}
	switch kind {
	case "webhook":
		return len(c.Token) >= 32
	case "slack", "discord", "teams":
		return c.Token == ""
	}
	return false
}
func Send(ctx context.Context, transport http.RoundTripper, d state.Delivery) bool {
	return deliver(ctx, transport, d) == ""
}

// Return only a fixed category. URLs, response bodies and transport errors can contain credentials.
func deliver(ctx context.Context, transport http.RoundTripper, d state.Delivery) string {
	var c Credentials
	if json.Unmarshal(d.Secret, &c) != nil || !c.Valid(d.Kind) {
		return "configuration"
	}
	message := "Neosco Launcher · Test notification"
	if d.Event != "test" {
		level := "Warning"
		if d.Critical {
			level = "Critical"
		}
		scope := "launcher"
		if d.Environment != "" {
			scope = d.Environment + "/" + d.App
		}
		message = fmt.Sprintf("Neosco Launcher · %s · #%d %s\n%s · %s", level, d.Incident, d.Event, scope, d.Reason)
	}
	var payload any
	switch d.Kind {
	case "email":
		if c.Email.send(ctx, message, nil) {
			return ""
		}
		return "email"
	case "telegram":
		c.URL = "https://api.telegram.org/bot" + c.Token + "/sendMessage"
		payload = map[string]string{"chat_id": c.Chat, "text": message}
	case "slack", "teams":
		payload = map[string]string{"text": message}
	case "discord":
		payload = map[string]any{"content": message, "allowed_mentions": map[string]any{"parse": []string{}}}
	case "webhook":
		payload = d
	default:
		return "configuration"
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "configuration"
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.URL, bytes.NewReader(body))
	if err != nil {
		return "configuration"
	}
	req.Header.Set("Content-Type", "application/json")
	if d.Kind == "webhook" {
		timestamp := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(c.Token))
		mac.Write([]byte(timestamp + "."))
		mac.Write(body)
		req.Header.Set("X-Neosco-Timestamp", timestamp)
		req.Header.Set("X-Neosco-Signature", fmt.Sprintf("sha256=%x", mac.Sum(nil)))
	}
	client := http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return "network"
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 401, 403:
		return "authorization"
	case 429:
		return "rate"
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return "response"
	}
	if d.Kind == "telegram" {
		var response struct {
			OK bool `json:"ok"`
		}
		if json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&response) != nil || !response.OK {
			return "response"
		}
	}
	return ""
}

const (
	maxConcurrentDeliveries = 8
	maxDeliveriesPerCycle   = 20
)

type deliveryResult struct {
	target string
	err    error
}

// One coordinator owns the persistent queue for this installation and
// dispatches at most one in-flight delivery per target up to a bounded worker limit.
func Run(ctx context.Context, db *state.Store, transport http.RoundTripper) {
	if ctx.Err() != nil {
		return
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()

	inFlight := make(map[string]struct{}, maxConcurrentDeliveries)
	done := make(chan deliveryResult, maxConcurrentDeliveries)
	var wg sync.WaitGroup
	defer wg.Wait()

	dispatched := 0
	dispatch := func() {
		if ctx.Err() != nil {
			return
		}
		slots := maxConcurrentDeliveries - len(inFlight)
		remaining := maxDeliveriesPerCycle - dispatched
		limit := min(slots, remaining)
		if limit <= 0 {
			return
		}
		exclude := make([]string, 0, len(inFlight))
		for target := range inFlight {
			exclude = append(exclude, target)
		}
		batch, err := db.NextDeliveries(time.Now(), exclude, limit)
		if err != nil || len(batch) == 0 {
			return
		}
		for _, d := range batch {
			if _, active := inFlight[d.Name]; active {
				continue
			}
			inFlight[d.Name] = struct{}{}
			dispatched++
			wg.Add(1)
			go func(delivery state.Delivery) {
				defer wg.Done()
				failure := deliver(ctx, transport, delivery)
				var finishErr error
				if ctx.Err() == nil {
					finishErr = db.FinishDeliveryResult(delivery, failure, time.Now())
				}
				done <- deliveryResult{target: delivery.Name, err: finishErr}
			}(d)
		}
	}

	dispatch()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case res := <-done:
			delete(inFlight, res.target)
			if res.err != nil {
				dispatched = maxDeliveriesPerCycle
			}
			for {
				select {
				case next := <-done:
					delete(inFlight, next.target)
					if next.err != nil {
						dispatched = maxDeliveriesPerCycle
					}
				default:
					goto drained
				}
			}
		drained:
			dispatch()
		case <-tick.C:
			dispatched = 0
			dispatch()
		}
	}
}
