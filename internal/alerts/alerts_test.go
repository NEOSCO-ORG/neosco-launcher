package alerts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"io"
	"net/http"
	"strings"
	"testing"
)

type local func(*http.Request) (*http.Response, error)

func (f local) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestDelivery(t *testing.T) {
	for _, kind := range []string{"telegram", "slack", "discord", "teams", "webhook"} {
		t.Run(kind, func(t *testing.T) {
			c := Credentials{URL: "https://receiver.example.test/" + rand.Text()}
			if kind == "telegram" {
				c = Credentials{Chat: "-101", Token: "123:" + rand.Text()}
			}
			if kind == "webhook" {
				c.Token = rand.Text() + rand.Text()
			}
			data, _ := json.Marshal(c)
			d := state.Delivery{Kind: kind, Secret: data, Event: "opened", Incident: 71, Reason: "Backup failed", Environment: "lab", App: "test"}
			code, reply := 200, `{"ok":true}`
			calls := 0
			mock := local(func(r *http.Request) (*http.Response, error) {
				calls++
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != "POST" || !strings.Contains(string(body), "Backup failed") || c.Token != "" && strings.Contains(string(body), c.Token) {
					t.Fatal("unexpected alert")
				}
				if kind == "telegram" && (r.URL.Host != "api.telegram.org" || r.URL.Path != "/bot"+c.Token+"/sendMessage" || !strings.Contains(string(body), `"chat_id":"-101"`)) {
					t.Fatal("invalid telegram destination")
				}
				if kind == "webhook" {
					mac := hmac.New(sha256.New, []byte(c.Token))
					mac.Write([]byte(r.Header.Get("X-Neosco-Timestamp") + "."))
					mac.Write(body)
					if r.Header.Get("X-Neosco-Signature") != fmt.Sprintf("sha256=%x", mac.Sum(nil)) {
						t.Fatal("incorrect signature")
					}
				}
				return &http.Response{StatusCode: code, Header: http.Header{"Location": {"https://other.example.test/"}}, Body: io.NopCloser(strings.NewReader(reply))}, nil
			})
			if !Send(t.Context(), mock, d) {
				t.Fatal("delivery")
			}
			code = 307
			if Send(t.Context(), mock, d) || calls != 2 {
				t.Fatal("redirect accepted")
			}
			code, reply = 200, `{"ok":false}`
			if kind == "telegram" && Send(t.Context(), mock, d) {
				t.Fatal("failure reported success")
			}
		})
	}
}
