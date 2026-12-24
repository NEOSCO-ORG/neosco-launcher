package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/skip2/go-qrcode"
)

func Recover(db *state.Store, user, password string) error {
	if utf8.RuneCountInString(password) < 12 || len(password) > 512 {
		return errors.New("use at least 12 characters and at most 512 bytes")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	return db.Recover(state.Account{Username: user, Salt: salt, Hash: passwordHash(password, salt)})
}

func (s *Server) factor(w http.ResponseWriter, r *http.Request, v session) {
	if v.relay {
		denied(w)
		return
	}
	var req struct{ Password, Code string }
	if !decode(w, r, &req) {
		return
	}
	cookie, err := r.Cookie(s.cookie)
	if err != nil || cookie == nil {
		denied(w)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	live, ok := s.sessions[cookie.Value]
	a, user, err := s.db.Lookup(v.user)
	if !ok || err != nil || user.Disabled || user.Revision != live.identity.Revision {
		denied(w)
		return
	}
	now := time.Now()
	limiter := s.attempts[v.user]
	if limiter == nil {
		limiter = new(attempts)
		s.attempts[v.user] = limiter
	}
	if limiter.blocked(w, now) {
		return
	}
	reject := func() {
		limiter.reject(now)
		s.db.RecordOutcome(v.user, "totp.rejected", v.user, state.OutcomeFailure)
		if r.PathValue("action") == "start" {
			fail(w, 400, "credentials", "Check your current password and try again.")
			return
		}
		fail(w, 400, "credentials", "Check your password and use a fresh code.")
	}
	if r.PathValue("action") != "confirm" && subtle.ConstantTimeCompare(a.Hash, passwordHash(req.Password, a.Salt)) != 1 {
		reject()
		return
	}
	var codes []string
	switch r.PathValue("action") {
	case "start":
		if user.TOTP {
			fail(w, 409, "enabled", "Two-step sign-in is already active.")
			return
		}
		live.seed = make([]byte, 20)
		rand.Read(live.seed)
		live.expires = now.Add(5 * time.Minute)
		seed := base32.StdEncoding.EncodeToString(live.seed)
		uri := "otpauth://totp/Neosco%20Launcher:" + url.PathEscape(v.user) + "?secret=" + seed + "&issuer=Neosco%20Launcher"
		image, e := qrcode.Encode(uri, qrcode.Medium, 240)
		if e != nil {
			fail(w, 500, "qr", "Could not create QR code.")
			return
		}
		s.sessions[cookie.Value] = live
		respond(w, 200, map[string]any{"seed": seed, "image": image})
		return
	case "confirm":
		if !now.Before(live.expires) || user.TOTP {
			fail(w, 409, "expired", "Start enrollment again.")
			return
		}
		codes, err = s.db.Enroll(v.user, live.seed, req.Code, now)
	case "disable":
		if !user.TOTP {
			fail(w, 409, "disabled", "Two-step sign-in is already off.")
			return
		}
		err = s.db.ConsumeFactor(v.user, req.Code, now, true)
	default:
		fail(w, 404, "action", "Unknown action.")
		return
	}
	if errors.Is(err, state.ErrInvalid) {
		reject()
		return
	}
	if err != nil {
		fail(w, 500, "state", "Could not change sign-in settings.")
		return
	}
	limiter.failures = 0
	live.seed = nil
	live.expires = time.Time{}
	live.identity.Revision++
	live.identity.TOTP = !user.TOTP
	s.sessions[cookie.Value] = live
	respond(w, 200, map[string]any{"codes": codes})
}

func (a *attempts) reject(now time.Time) {
	a.failures++
	if a.failures >= attemptLimit {
		a.blockedUntil = now.Add(time.Minute)
		a.failures = 0
	}
}

const attemptLimit = 5

func (a *attempts) blocked(w http.ResponseWriter, now time.Time) bool {
	if !now.Before(a.blockedUntil) {
		return false
	}
	seconds := strconv.Itoa(int((a.blockedUntil.Sub(now) + time.Second - 1) / time.Second))
	w.Header().Set("Retry-After", seconds)
	w.Header().Set("RateLimit-Limit", strconv.Itoa(attemptLimit))
	w.Header().Set("RateLimit-Remaining", "0")
	w.Header().Set("RateLimit-Reset", seconds)
	fail(w, 429, "locked", "Too many attempts. Wait for the retry interval.")
	return true
}
