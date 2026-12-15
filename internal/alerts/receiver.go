package alerts

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

// Telegram binds only the webhook endpoint. Administration and application
// traffic never share this listener.
type Telegram struct {
	listener          net.Listener
	secret, dashboard string
}

func OpenTelegram(plan state.PortPlan) (Telegram, error) {
	var t Telegram
	t.dashboard = os.Getenv("NEOSCO_TELEGRAM_DASHBOARD_URL")
	if t.dashboard != "" {
		u, err := url.Parse(t.dashboard)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || len(t.dashboard) > 512 || strings.ContainsAny(t.dashboard, " \t\r\n") {
			return Telegram{}, errors.New("expected an HTTPS dashboard URL without credentials, query or fragment")
		}
	}
	port, file := os.Getenv("NEOSCO_TELEGRAM_WEBHOOK_PORT"), os.Getenv("NEOSCO_TELEGRAM_WEBHOOK_SECRET_FILE")
	if port == "" && file == "" {
		return t, nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1024 || n > 65535 || plan.Reserved(n) || file == "" {
		return Telegram{}, errors.New("configure the Telegram webhook port outside the reserved range and supply a secret file")
	}
	f, err := os.Open(file)
	if err != nil {
		return Telegram{}, errors.New("cannot read Telegram webhook secret file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 260))
	t.secret = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if err != nil || !regexp.MustCompile("^[a-zA-Z0-9_-]{1,256}$").MatchString(t.secret) {
		return Telegram{}, errors.New("invalid Telegram webhook secret")
	}
	t.listener, err = net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(n))
	if err != nil {
		return Telegram{}, errors.New("Telegram webhook port is unavailable")
	}
	return t, nil
}
func (t Telegram) Webhook() bool { return t.secret != "" }
func (t Telegram) Close() {
	if t.listener != nil {
		_ = t.listener.Close()
	}
}

func (t Telegram) handler(db *state.Store, transport http.RoundTripper) http.Handler {
	mux := http.NewServeMux()
	var mu sync.Mutex
	mux.HandleFunc("POST /telegram", func(w http.ResponseWriter, r *http.Request) {
		supplied := r.Header.Get("X-Telegram-Bot-Api-Secret-Token")
		if t.secret == "" || subtle.ConstantTimeCompare([]byte(supplied), []byte(t.secret)) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var update telegramUpdate
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if decoder.Decode(&update) != nil || decoder.Decode(new(any)) != io.EOF || update.ID < 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		receiver, err := db.Receiver()
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if update.ID >= receiver.Cursor && !t.receive(r.Context(), db, transport, receiver, &update) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
