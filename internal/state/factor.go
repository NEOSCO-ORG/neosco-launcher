package state

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/binary"
	"fmt"
	"time"
)

// MatchStep implements the six-digit RFC 6238 profile used by authenticator apps.
func MatchStep(seed []byte, code string, now time.Time) int64 {
	if len(code) != 6 {
		return -1
	}
	step := now.Unix() / 30
	for _, n := range []int64{step, step - 1, step + 1} {
		mac := hmac.New(sha1.New, seed)
		mac.Write(binary.BigEndian.AppendUint64(nil, uint64(n)))
		digest := mac.Sum(nil)
		offset := digest[len(digest)-1] & 15
		number := binary.BigEndian.Uint32(digest[offset:]) & 0x7fffffff
		if subtle.ConstantTimeCompare([]byte(fmt.Sprintf("%06d", number%1000000)), []byte(code)) == 1 {
			return n
		}
	}
	return -1
}

func factorRef(user string) ref { return ref{"user", user, "totp"} }
func (s *Store) Enroll(user string, seed []byte, code string, now time.Time) ([]string, error) {
	step := MatchStep(seed, code, now)
	if step < 0 || len(seed) != 20 {
		return nil, ErrInvalid
	}
	s.vault.RLock()
	defer s.vault.RUnlock()
	s.identitiesMu.Lock()
	defer s.identitiesMu.Unlock()
	codes := make([]string, 10)
	err := s.change(user, "totp.enable", user, func(tx *sql.Tx) error {
		result, err := tx.Exec("UPDATE users SET last_step=?,revision=revision+1 WHERE username=? AND last_step IS NULL", step, user)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrInvalid
		}
		if err = s.vault.put(tx, factorRef(user), seed); err != nil {
			return err
		}
		for i := range codes {
			codes[i] = rand.Text()
			digest := sha256.Sum256([]byte(codes[i]))
			if _, err = tx.Exec("INSERT INTO recovery_codes VALUES(?,?)", user, digest[:]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = s.refreshIdentitiesLocked(); err != nil {
		return nil, err
	}
	return codes, nil
}

// ConsumeFactor records an accepted step or removes one high-entropy recovery
// code in the same transaction as the audit event and any requested disable.
func (s *Store) ConsumeFactor(user, code string, now time.Time, disable bool) error {
	s.vault.RLock()
	defer s.vault.RUnlock()
	action := "totp.verify"
	if len(code) != 6 {
		action = "totp.recovery"
	}
	if disable {
		action = "totp.disable"
		s.identitiesMu.Lock()
		defer s.identitiesMu.Unlock()
	}
	if err := s.change(user, action, user, func(tx *sql.Tx) error {
		var result sql.Result
		var err error
		if len(code) == 6 {
			seed, e := s.vault.get(tx, factorRef(user))
			if e != nil {
				return e
			}
			step := MatchStep(seed, code, now)
			if step < 0 {
				return ErrInvalid
			}
			result, err = tx.Exec("UPDATE users SET last_step=? WHERE username=? AND last_step<?", step, user, step)
		} else {
			digest := sha256.Sum256([]byte(code))
			result, err = tx.Exec("DELETE FROM recovery_codes WHERE username=? AND digest=?", user, digest[:])
		}
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrInvalid
		}
		if disable {
			return clearFactor(tx, user)
		}
		return nil
	}); err != nil {
		return err
	}
	if disable {
		return s.refreshIdentitiesLocked()
	}
	return nil
}

func clearFactor(tx *sql.Tx, user string) error {
	if _, err := tx.Exec("DELETE FROM recovery_codes WHERE username=?", user); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM secrets WHERE scope='user' AND owner=? AND field='totp'", user); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE users SET last_step=NULL,revision=revision+1 WHERE username=?", user)
	return err
}

func (s *Store) Recover(a Account) error {
	s.identitiesMu.Lock()
	defer s.identitiesMu.Unlock()
	if err := s.change("local-console", "user.recover", a.Username, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE users SET salt=?,hash=? WHERE username=? AND disabled=0 AND global_admin=1", a.Salt, a.Hash, a.Username)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return clearFactor(tx, a.Username)
	}); err != nil {
		return err
	}
	return s.refreshIdentitiesLocked()
}
