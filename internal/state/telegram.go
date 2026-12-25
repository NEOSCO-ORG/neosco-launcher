package state

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type TelegramStatus struct {
	Webhook bool   `json:"webhook"`
	Target  string `json:"target,omitempty"`
	Handle  string `json:"handle,omitempty"`
	Status  string `json:"status"`
	Paired  bool   `json:"paired"`
}

func (s *Store) TelegramStatus(u Identity) (TelegramStatus, error) {
	var result TelegramStatus
	err := s.readDB.QueryRow(`SELECT r.target,r.handle,r.status,EXISTS(SELECT 1 FROM telegram_links WHERE username=? AND sender IS NOT NULL AND revision=?)
 FROM telegram_receiver r JOIN alert_targets t ON t.name=r.target
 WHERE ? OR EXISTS(SELECT 1 FROM roles WHERE username=? AND role IN ('admin','operator') AND (t.environment IS NULL OR environment=t.environment))`, u.Username, u.Revision, u.Global, u.Username).Scan(&result.Target, &result.Handle, &result.Status, &result.Paired)
	if err == sql.ErrNoRows {
		return TelegramStatus{Status: "off"}, nil
	}
	if !u.Global {
		result.Target = ""
	}
	return result, err
}

func (s *Store) SetReceiver(u Identity, target string) error {
	if !u.Global || u.Disabled {
		return ErrInvalid
	}
	action := "telegram.enable"
	if target == "" {
		action = "telegram.disable"
	}
	return s.change(u.Username, action, target, func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM telegram_receiver"); err != nil {
			return err
		}
		if target == "" {
			return nil
		}
		res, err := tx.Exec(`INSERT INTO telegram_receiver(id,target,generation,started)
 SELECT 1,name,?,? FROM alert_targets WHERE name=? AND kind='telegram'`, rand.Text(), time.Now().Unix(), target)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrInvalid
		}
		return nil
	})
}

func (s *Store) TelegramCode(u Identity, unlink bool) (string, error) {
	code, action := "", "telegram.unlink"
	if !unlink {
		code, action = rand.Text(), "telegram.code"
	}
	err := s.change(u.Username, action, u.Username, func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM telegram_links WHERE username=?", u.Username); err != nil {
			return err
		}
		if unlink {
			return nil
		}
		digest := sha256.Sum256([]byte(code))
		res, err := tx.Exec(`INSERT INTO telegram_links(username,revision,generation,code,expires)
 SELECT u.username,u.revision,r.generation,?,? FROM telegram_receiver r JOIN alert_targets t ON t.name=r.target
 JOIN users u ON u.username=? WHERE u.disabled=0 AND u.revision=? AND r.status='connected' AND
 (u.global_admin=1 OR EXISTS(SELECT 1 FROM roles WHERE username=u.username AND role IN ('admin','operator') AND (t.environment IS NULL OR environment=t.environment)))`, digest[:], time.Now().Add(5*time.Minute).Unix(), u.Username, u.Revision)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrInvalid
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

type Receiver struct {
	Generation, Handle string
	Cursor, Started    int64
	Secret             []byte `json:"-"`
}

func (s *Store) Receiver() (Receiver, error) {
	s.vault.RLock()
	defer s.vault.RUnlock()
	var r Receiver
	var target string
	tx, err := s.readDB.Begin()
	if err != nil {
		return r, err
	}
	defer tx.Rollback()
	err = tx.QueryRow("SELECT generation,handle,cursor,started,target FROM telegram_receiver WHERE status NOT IN ('conflict','unauthorized')").Scan(&r.Generation, &r.Handle, &r.Cursor, &r.Started, &target)
	if err != nil {
		return r, err
	}
	r.Secret, err = s.vault.get(tx, ref{"alert", "launcher", target})
	return r, err
}

func (s *Store) ReceiverStatus(r Receiver, status string) error {
	res, err := s.db.Exec("UPDATE telegram_receiver SET status=?,handle=? WHERE generation=? AND (status<>? OR handle<>?)", status, r.Handle, r.Generation, status, r.Handle)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists bool
		if err = s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM telegram_receiver WHERE generation=?)", r.Generation).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrMissing
		}
	}
	return nil
}

type TelegramCommand struct {
	Update       int64
	Sender       []byte
	Action, Code string
	Incident     int64
}

// The cursor, authorization check, incident transition and audit entry share
// a transaction. Replacing the receiver invalidates in-flight poll results.
func (s *Store) ApplyTelegram(r Receiver, c TelegramCommand) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE telegram_receiver SET cursor=? WHERE generation=? AND cursor<=? AND status='connected'", c.Update+1, r.Generation, c.Update)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", ErrMissing
	}
	reply, err := telegramCommand(tx, r, c)
	if err != nil {
		return "", err
	}
	return reply, tx.Commit()
}

func telegramCommand(tx *sql.Tx, r Receiver, c TelegramCommand) (string, error) {
	if len(c.Sender) != sha256.Size || c.Action == "" {
		return "", nil
	}
	var user string
	if c.Action == "pair" {
		sum := sha256.Sum256([]byte(c.Code))
		err := tx.QueryRow(`UPDATE telegram_links SET code=NULL,sender=?,expires=0
 WHERE generation=? AND code=? AND expires>? AND NOT EXISTS(SELECT 1 FROM telegram_links WHERE sender=?)
 AND EXISTS(SELECT 1 FROM users WHERE username=telegram_links.username AND disabled=0 AND revision=telegram_links.revision)
 RETURNING username`, c.Sender, r.Generation, sum[:], time.Now().Unix(), c.Sender).Scan(&user)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		_, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,'telegram.pair',?)", user, user)
		return "Account linked. Use /status to list open incidents.", err
	}
	err := tx.QueryRow(`SELECT u.username FROM users u JOIN telegram_links l ON u.username=l.username
 WHERE l.sender=? AND l.generation=? AND u.disabled=0 AND u.revision=l.revision`, c.Sender, r.Generation).Scan(&user)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if c.Action != "status" && c.Action != "acknowledge" && c.Action != "silence" {
		return "", nil
	}
	// Both the user's current roles and the selected destination constrain access.
	rows, err := tx.Query(`SELECT i.id,i.environment,i.app,i.reason,i.acknowledged!='',i.muted
 FROM incidents i JOIN telegram_receiver r ON r.generation=? JOIN alert_targets t ON t.name=r.target
 JOIN users u ON u.username=? WHERE i.resolved=0 AND (?='status' OR i.id=?)
 AND (t.environment IS NULL OR i.environment=t.environment) AND (t.critical=0 OR i.critical=1)
 AND (u.global_admin=1 OR EXISTS(SELECT 1 FROM roles WHERE username=u.username AND environment=i.environment AND role IN ('admin','operator')))
 ORDER BY i.id DESC LIMIT 10`, r.Generation, user, c.Action, c.Incident)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var env string
	var lines []string
	for rows.Next() {
		var id, muted int64
		var app, reason string
		var ack bool
		if err = rows.Scan(&id, &env, &app, &reason, &ack, &muted); err != nil {
			return "", err
		}
		scope := "launcher"
		if env != "" {
			scope = env
			if app != "" {
				scope += "/" + app
			}
		}
		if ack {
			reason += " (acknowledged)"
		} else if muted > time.Now().Unix() {
			reason += " (silenced)"
		}
		lines = append(lines, fmt.Sprintf("#%d %s · %s", id, scope, reason))
	}
	if err = rows.Err(); err != nil {
		return "", err
	}
	if c.Action == "status" {
		if len(lines) == 0 {
			return "No open incidents in scope.", nil
		}
		return "Latest open incidents\n" + strings.Join(lines, "\n") + "\n/ack ID · /silence ID", nil
	}
	if len(lines) == 0 {
		return "Incident unavailable.", nil
	}
	if err = incidentAction(tx, user, env, c.Incident, c.Action); err == ErrMissing {
		return "Incident unavailable.", nil
	} else if err != nil {
		return "", err
	}
	target := env + "/" + strconv.FormatInt(c.Incident, 10)
	_, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,?,?)", user, "telegram."+c.Action, target)
	if c.Action == "silence" {
		return "Reminders silenced for one hour.", err
	}
	return "Incident acknowledged.", err
}
