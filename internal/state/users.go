package state

import (
	"database/sql"
	"errors"
	"maps"
	"unicode/utf8"
)

func validLabel(label string, max int) bool {
	if utf8.RuneCountInString(label) > max {
		return false
	}
	for _, r := range label {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

func ValidGroup(group string) bool { return validLabel(group, 40) }

func ValidDisplayName(name string) bool { return validLabel(name, 80) }

type Identity struct {
	TOTP     bool              `json:"totp"`
	Username string            `json:"username"`
	Global   bool              `json:"global"`
	Disabled bool              `json:"disabled"`
	Roles    map[string]string `json:"roles"`
	Revision int               `json:"-"`
}

func (u Identity) Role(env string) string {
	if u.Disabled {
		return ""
	}
	if u.Global {
		return "admin"
	}
	return u.Roles[env]
}

type identitySnapshot struct {
	users map[string]Identity
}

func (s *Store) loadIdentitySnapshot() (*identitySnapshot, error) {
	users := make(map[string]Identity)
	rows, err := s.db.Query("SELECT username,global_admin,disabled,revision,last_step IS NOT NULL FROM users")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var u Identity
		u.Roles = map[string]string{}
		if err = rows.Scan(&u.Username, &u.Global, &u.Disabled, &u.Revision, &u.TOTP); err != nil {
			rows.Close()
			return nil, err
		}
		users[u.Username] = u
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	roleRows, err := s.db.Query("SELECT username,environment,role FROM roles")
	if err != nil {
		return nil, err
	}
	for roleRows.Next() {
		var username, env, role string
		if err = roleRows.Scan(&username, &env, &role); err != nil {
			roleRows.Close()
			return nil, err
		}
		if u, ok := users[username]; ok {
			u.Roles[env] = role
		}
	}
	if err = errors.Join(roleRows.Err(), roleRows.Close()); err != nil {
		return nil, err
	}
	return &identitySnapshot{users: users}, nil
}

func (s *Store) refreshIdentities() error {
	s.identitiesMu.Lock()
	defer s.identitiesMu.Unlock()
	return s.refreshIdentitiesLocked()
}

func (s *Store) refreshIdentitiesLocked() error {
	snap, err := s.loadIdentitySnapshot()
	if err != nil {
		return err
	}
	s.identities.Store(snap)
	return nil
}

func (s *Store) LookupIdentity(username string) (Identity, error) {
	snap := s.identities.Load()
	if snap == nil {
		return Identity{}, sql.ErrNoRows
	}
	u, ok := snap.users[username]
	if !ok {
		return Identity{}, sql.ErrNoRows
	}
	roles := make(map[string]string, len(u.Roles))
	maps.Copy(roles, u.Roles)
	u.Roles = roles
	return u, nil
}

func (s *Store) Lookup(username string) (Account, Identity, error) {
	var a Account
	var u Identity
	u.Roles = map[string]string{}
	err := s.readDB.QueryRow("SELECT username,salt,hash,global_admin,disabled,revision,last_step IS NOT NULL FROM users WHERE username=?", username).Scan(&a.Username, &a.Salt, &a.Hash, &u.Global, &u.Disabled, &u.Revision, &u.TOTP)
	if err != nil {
		return a, u, err
	}
	u.Username = a.Username
	if u.Global {
		return a, u, nil
	}
	rows, err := s.readDB.Query("SELECT environment,role FROM roles WHERE username=?", username)
	if err != nil {
		return a, u, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, role string
		if err = rows.Scan(&key, &role); err != nil {
			return a, u, err
		}
		u.Roles[key] = role
	}
	return a, u, rows.Err()
}

func (s *Store) Users() ([]Identity, error) {
	rows, err := s.readDB.Query("SELECT username FROM users ORDER BY username")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	users := []Identity{}
	for _, name := range names {
		_, u, err := s.Lookup(name)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, nil
}

var ErrMissing = errors.New("record not found")
var ErrInvalid = errors.New("invalid settings")

func (s *Store) change(actor, action, target string, apply func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = apply(tx); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,?,?)", actor, action, target); err != nil {
		return err
	}
	return tx.Commit()
}

// ConfigureUser replaces all grants atomically. Any edit invalidates prior sessions.
func (s *Store) ConfigureUser(actor string, u Identity, credentials *Account, create bool) error {
	if actor == u.Username || (create && credentials == nil) || (u.Global && len(u.Roles) != 0) {
		return ErrInvalid
	}
	action := "user.update"
	if create {
		action = "user.create"
	} else if credentials != nil {
		action = "user.reset-password"
	} else if u.Disabled {
		action = "user.disable"
	}
	s.identitiesMu.Lock()
	defer s.identitiesMu.Unlock()
	if err := s.change(actor, action, u.Username, func(tx *sql.Tx) error {
		if create {
			result, err := tx.Exec("INSERT INTO users(username,salt,hash,global_admin,disabled) VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING", u.Username, credentials.Salt, credentials.Hash, u.Global, u.Disabled)
			if err != nil {
				return err
			}
			if n, _ := result.RowsAffected(); n == 0 {
				return ErrDuplicate
			}
		} else {
			result, err := tx.Exec("UPDATE users SET global_admin=?,disabled=?,revision=revision+1 WHERE username=?", u.Global, u.Disabled, u.Username)
			if err != nil {
				return err
			}
			if n, _ := result.RowsAffected(); n == 0 {
				return ErrMissing
			}
			if credentials != nil {
				if _, err = tx.Exec("UPDATE users SET salt=?,hash=? WHERE username=?", credentials.Salt, credentials.Hash, u.Username); err != nil {
					return err
				}
			}
			if _, err = tx.Exec("DELETE FROM roles WHERE username=?", u.Username); err != nil {
				return err
			}
		}
		for env, role := range u.Roles {
			if role != "admin" && role != "operator" && role != "viewer" {
				return ErrInvalid
			}
			if _, err := tx.Exec("INSERT INTO roles VALUES(?,?,?)", u.Username, env, role); err != nil {
				return ErrInvalid
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return s.refreshIdentitiesLocked()
}

func (s *Store) EditEnvironment(actor, key, name string, stable *bool, group *string) error {
	if group != nil && !ValidGroup(*group) {
		return ErrInvalid
	}
	action := "environment.rename"
	if stable != nil || group != nil {
		action = "environment.configure"
	}
	return s.change(actor, action, key, func(tx *sql.Tx) error {
		result, err := tx.Exec("UPDATE environments SET name=?,stable_only=COALESCE(?,stable_only),group_label=COALESCE(?,group_label) WHERE key=?", name, stable, group, key)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			return ErrMissing
		}
		return nil
	})
}

type Event struct {
	Time    string `json:"time"`
	Actor   string `json:"actor"`
	Action  string `json:"action"`
	Target  string `json:"target"`
	Outcome string `json:"outcome"`
	Source  string `json:"source,omitempty"`
}

const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
)

func (s *Store) Record(actor, action, target string) error {
	return s.RecordOutcome(actor, action, target, OutcomeSuccess)
}
func (s *Store) RecordOutcome(actor, action, target, outcome string) error {
	if outcome != OutcomeSuccess && outcome != OutcomeFailure {
		return ErrInvalid
	}
	_, err := s.db.Exec("INSERT INTO audit(actor,action,target,outcome) VALUES(?,?,?,?)", actor, action, target, outcome)
	return err
}

// RecordRelay attributes a relay action to both the relay actor and the
// originating hub address.
func (s *Store) RecordRelay(actor, source, action, target, outcome string) error {
	if outcome != OutcomeSuccess && outcome != OutcomeFailure {
		return ErrInvalid
	}
	_, err := s.db.Exec("INSERT INTO audit(actor,action,target,outcome,source) VALUES(?,?,?,?,?)", actor, action, target, outcome, source)
	return err
}
func (s *Store) Audit() ([]Event, error) {
	rows, err := s.readDB.Query("SELECT occurred_at,actor,action,target,outcome,source FROM audit ORDER BY id DESC LIMIT 200")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Event{}
	for rows.Next() {
		var e Event
		if err = rows.Scan(&e.Time, &e.Actor, &e.Action, &e.Target, &e.Outcome, &e.Source); err != nil {
			return nil, err
		}
		items = append(items, e)
	}
	return items, rows.Err()
}
