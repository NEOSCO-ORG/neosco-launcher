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
	s.sessionsMu.RLock()
	live, ok := s.sessions[cookie.Value]
	s.sessionsMu.RUnlock()
	a, user, err := s.db.Lookup(v.user)
	if !ok || err != nil || user.Disabled || user.Revision != live.identity.Revision {
		denied(w)
		return
	}
	now := time.Now()
	s.attemptsMu.Lock()
	limiter := s.attempts[v.user]
	if limiter == nil {
		limiter = new(attempts)
		s.attempts[v.user] = limiter
	}
	blockedCopy := *limiter
	blocked := now.Before(blockedCopy.blockedUntil)
	s.attemptsMu.Unlock()
	if blocked {
		blockedCopy.blocked(w, now)
		return
	}
	reject := func() {
		s.attemptsMu.Lock()
		limiter.reject(now)
		s.attemptsMu.Unlock()
		s.db.RecordOutcome(v.user, "totp.rejected", v.user, state.OutcomeFailure)
		if r.PathValue("action") == "start" {
			fail(w, 400, "credentials", "Check your current password and try again.")
			return
		}
		fail(w, 400, "credentials", "Check your password and use a fresh code.")
	}
	if r.PathValue("action") != "confirm" {
		derived, hashErr := s.hashPassword(r.Context(), req.Password, a.Salt)
		if hashErr != nil {
			return
		}
		if subtle.ConstantTimeCompare(a.Hash, derived) != 1 {
			reject()
			return
		}
	}
	var codes []string
	switch r.PathValue("action") {
	case "start":
		if user.TOTP {
			fail(w, 409, "enabled", "Two-step sign-in is already active.")
			return
		}
		seedBytes := make([]byte, 20)
		rand.Read(seedBytes)
		expires := now.Add(5 * time.Minute)
		seed := base32.StdEncoding.EncodeToString(seedBytes)
		uri := "otpauth://totp/Neosco%20Launcher:" + url.PathEscape(v.user) + "?secret=" + seed + "&issuer=Neosco%20Launcher"
		image, e := qrcode.Encode(uri, qrcode.Medium, 240)
		if e != nil {
			fail(w, 500, "qr", "Could not create QR code.")
			return
		}
		s.sessionsMu.Lock()
		if cur, exists := s.sessions[cookie.Value]; exists {
			cur.seed = seedBytes
			cur.expires = expires
			s.sessions[cookie.Value] = cur
		}
		s.sessionsMu.Unlock()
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
	s.attemptsMu.Lock()
	limiter.failures = 0
	s.attemptsMu.Unlock()
	live.seed = nil
	live.expires = time.Time{}
	live.identity.Revision++
	live.identity.TOTP = !user.TOTP
	s.sessionsMu.Lock()
	s.sessions[cookie.Value] = live
	s.sessionsMu.Unlock()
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
