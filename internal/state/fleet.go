package state

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var (
	fleetKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	fleetIDPattern  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	FleetErrAuth    = errors.New("invalid relay credential")
)

type FleetLink struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Role     string   `json:"role"`
	IPAllow  []string `json:"ipAllow"`
	Created  int64    `json:"created"`
	Rotated  int64    `json:"rotated"`
	LastUsed int64    `json:"lastUsed"`
}

type FleetSpoke struct {
	Key           string `json:"key"`
	Name          string `json:"name"`
	URL           string `json:"url"`
	AllowHTTP     bool   `json:"allowHttp"`
	CAPEM         string `json:"caPem,omitempty"`
	HasCredential bool   `json:"hasCredential"`
	Created       int64  `json:"created"`
	Updated       int64  `json:"updated"`
}

type FleetSpokeCredential struct {
	Spoke           FleetSpoke
	Credential      string
	ValidCredential bool
}

func validFleetRole(role string) bool {
	return role == "viewer" || role == "operator" || role == "admin"
}

func newFleetToken() (id, token string, err error) {
	rawID := make([]byte, 8)
	if _, err = rand.Read(rawID); err != nil {
		return "", "", err
	}
	id = hex.EncodeToString(rawID)
	secretBytes := make([]byte, 32)
	if _, err = rand.Read(secretBytes); err != nil {
		return "", "", err
	}
	return id, "nsl." + id + "." + base64.RawURLEncoding.EncodeToString(secretBytes), nil
}

func parseFleetToken(token string) (id, secret string, ok bool) {
	if len(token) < 24 || len(token) > 256 {
		return "", "", false
	}
	rest, found := strings.CutPrefix(token, "nsl.")
	if !found {
		return "", "", false
	}
	id, secret, found = strings.Cut(rest, ".")
	if !found || !fleetIDPattern.MatchString(id) || len(secret) < 20 || len(secret) > 128 || strings.ContainsAny(secret, " \t\r\n") {
		return "", "", false
	}
	return id, secret, true
}

func (s *Store) FleetLinks() ([]FleetLink, error) {
	rows, err := s.readDB.Query("SELECT id,name,role,ip_allow,created,rotated,last_used FROM fleet_links ORDER BY name,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	links := []FleetLink{}
	for rows.Next() {
		var link FleetLink
		var allow string
		if err = rows.Scan(&link.ID, &link.Name, &link.Role, &allow, &link.Created, &link.Rotated, &link.LastUsed); err != nil {
			return nil, err
		}
		link.IPAllow = strings.Fields(allow)
		if link.IPAllow == nil {
			link.IPAllow = []string{}
		}
		links = append(links, link)
	}
	return links, rows.Err()
}

func (s *Store) CreateFleetLink(actor, name, role string, ipAllow []string) (FleetLink, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || !validLabel(name, 60) {
		return FleetLink{}, "", ErrInvalid
	}
	if role == "" {
		role = "admin"
	}
	if !validFleetRole(role) {
		return FleetLink{}, "", ErrInvalid
	}
	allow := ""
	var err error
	if len(ipAllow) > 0 {
		if allow, err = normalizeAllowlist(ipAllow); err != nil {
			return FleetLink{}, "", ErrInvalid
		}
	}
	id, token, err := newFleetToken()
	if err != nil {
		return FleetLink{}, "", err
	}
	_, secret, _ := parseFleetToken(token)
	now := time.Now().Unix()
	link := FleetLink{ID: id, Name: name, Role: role, IPAllow: strings.Fields(allow), Created: now, Rotated: now}
	if link.IPAllow == nil {
		link.IPAllow = []string{}
	}
	s.vault.RLock()
	defer s.vault.RUnlock()
	err = s.change(actor, "fleet.link.create", id, func(tx *sql.Tx) error {
		var exists bool
		if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM fleet_links WHERE name=?)", name).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrDuplicate
		}
		if _, err = tx.Exec("INSERT INTO fleet_links(id,name,role,ip_allow,created,rotated,last_used) VALUES(?,?,?,?,?,?,0)", id, name, role, allow, now, now); err != nil {
			return err
		}
		return s.vault.put(tx, ref{"fleet-link", id, "token"}, []byte(secret))
	})
	if err != nil {
		return FleetLink{}, "", err
	}
	return link, token, nil
}

func (s *Store) RotateFleetLink(actor, id string) (FleetLink, string, error) {
	if !fleetIDPattern.MatchString(id) {
		return FleetLink{}, "", ErrMissing
	}
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return FleetLink{}, "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	token := "nsl." + id + "." + secret
	now := time.Now().Unix()
	var link FleetLink
	s.vault.RLock()
	defer s.vault.RUnlock()
	err := s.change(actor, "fleet.link.rotate", id, func(tx *sql.Tx) error {
		var allow string
		err := tx.QueryRow("SELECT id,name,role,ip_allow,created,rotated,last_used FROM fleet_links WHERE id=?", id).Scan(&link.ID, &link.Name, &link.Role, &allow, &link.Created, &link.Rotated, &link.LastUsed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMissing
		}
		if err != nil {
			return err
		}
		link.IPAllow = strings.Fields(allow)
		if link.IPAllow == nil {
			link.IPAllow = []string{}
		}
		if _, err = tx.Exec("UPDATE fleet_links SET rotated=? WHERE id=?", now, id); err != nil {
			return err
		}
		link.Rotated = now
		return s.vault.put(tx, ref{"fleet-link", id, "token"}, []byte(secret))
	})
	if err != nil {
		return FleetLink{}, "", err
	}
	return link, token, nil
}

func (s *Store) RevokeFleetLink(actor, id string) error {
	if !fleetIDPattern.MatchString(id) {
		return ErrMissing
	}
	s.vault.RLock()
	defer s.vault.RUnlock()
	return s.change(actor, "fleet.link.revoke", id, func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM secrets WHERE scope='fleet-link' AND owner=? AND field='token'", id); err != nil {
			return err
		}
		res, err := tx.Exec("DELETE FROM fleet_links WHERE id=?", id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}

const fleetLinkLastUsedCooldown int64 = 60

// AuthenticateFleetLink verifies the explicit relay credential without ever
// exposing its stored value. Unknown or malformed credentials share one error.
func (s *Store) AuthenticateFleetLink(token string) (FleetLink, error) {
	id, secret, ok := parseFleetToken(token)
	if !ok {
		return FleetLink{}, FleetErrAuth
	}
	var link FleetLink
	var allow string
	err := func() error {
		s.vault.RLock()
		defer s.vault.RUnlock()
		tx, err := s.readDB.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		err = tx.QueryRow("SELECT id,name,role,ip_allow,created,rotated,last_used FROM fleet_links WHERE id=?", id).Scan(&link.ID, &link.Name, &link.Role, &allow, &link.Created, &link.Rotated, &link.LastUsed)
		if errors.Is(err, sql.ErrNoRows) {
			return FleetErrAuth
		}
		if err != nil {
			return err
		}
		raw, err := s.vault.get(tx, ref{"fleet-link", id, "token"})
		if err != nil {
			return FleetErrAuth
		}
		if subtle.ConstantTimeCompare(raw, []byte(secret)) != 1 {
			return FleetErrAuth
		}
		return nil
	}()
	if err != nil {
		return FleetLink{}, err
	}
	now := time.Now().Unix()
	if link.LastUsed <= 0 || now-link.LastUsed >= fleetLinkLastUsedCooldown {
		if _, err = s.db.Exec("UPDATE fleet_links SET last_used=? WHERE id=? AND last_used < ?", now, id, now-fleetLinkLastUsedCooldown+1); err != nil {
			return FleetLink{}, err
		}
		link.LastUsed = now
	}
	link.IPAllow = strings.Fields(allow)
	if link.IPAllow == nil {
		link.IPAllow = []string{}
	}
	return link, nil
}

func (s *Store) FleetLinkAllows(link FleetLink, address netip.Addr) bool {
	if len(link.IPAllow) == 0 {
		return true
	}
	if address.Is4In6() {
		address = address.Unmap()
	}
	for _, entry := range link.IPAllow {
		if strings.Contains(entry, "/") {
			if prefix, err := netip.ParsePrefix(entry); err == nil && prefix.Contains(address) {
				return true
			}
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			if addr == address {
				return true
			}
		}
	}
	return false
}

func (s *Store) FleetSpokes() ([]FleetSpoke, error) {
	rows, err := s.readDB.Query(`SELECT s.key,s.name,s.url,s.allow_http,s.ca_pem,
 EXISTS(SELECT 1 FROM secrets WHERE scope='fleet-spoke' AND owner=s.key AND field='credential'),s.created,s.updated
 FROM fleet_spokes s ORDER BY s.name,s.key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	spokes := []FleetSpoke{}
	for rows.Next() {
		var sp FleetSpoke
		if err = rows.Scan(&sp.Key, &sp.Name, &sp.URL, &sp.AllowHTTP, &sp.CAPEM, &sp.HasCredential, &sp.Created, &sp.Updated); err != nil {
			return nil, err
		}
		spokes = append(spokes, sp)
	}
	return spokes, rows.Err()
}

func (s *Store) FleetSpokesWithCredentials(keys []string) ([]FleetSpokeCredential, error) {
	query := `SELECT s.key,s.name,s.url,s.allow_http,s.ca_pem,
 sec.ciphertext IS NOT NULL,s.created,s.updated,sec.ciphertext
 FROM fleet_spokes s
 LEFT JOIN secrets sec ON sec.scope='fleet-spoke' AND sec.owner=s.key AND sec.field='credential'`
	var args []any
	if len(keys) > 0 {
		query += " WHERE s.key IN (" + strings.Repeat("?,", len(keys)-1) + "?)"
		args = make([]any, len(keys))
		for i, k := range keys {
			args[i] = k
		}
	}
	query += " ORDER BY s.name,s.key"
	s.vault.RLock()
	defer s.vault.RUnlock()
	rows, err := s.readDB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	spokes := []FleetSpokeCredential{}
	for rows.Next() {
		var item FleetSpokeCredential
		var ciphertext []byte
		if err = rows.Scan(
			&item.Spoke.Key, &item.Spoke.Name, &item.Spoke.URL,
			&item.Spoke.AllowHTTP, &item.Spoke.CAPEM, &item.Spoke.HasCredential,
			&item.Spoke.Created, &item.Spoke.Updated, &ciphertext,
		); err != nil {
			return nil, err
		}
		if item.Spoke.HasCredential {
			if raw, openErr := s.vault.open(ref{"fleet-spoke", item.Spoke.Key, "credential"}, ciphertext); openErr == nil {
				item.Credential = string(raw)
				item.ValidCredential = true
			}
		}
		spokes = append(spokes, item)
	}
	return spokes, rows.Err()
}

func validFleetSpoke(sp FleetSpoke, credential string, create bool) error {
	if !fleetKeyPattern.MatchString(sp.Key) || sp.Key == "neosco-launcher" {
		return ErrInvalid
	}
	sp.Name = strings.TrimSpace(sp.Name)
	if sp.Name == "" || !validLabel(sp.Name, 80) || sp.URL == "" || len(sp.URL) > 2048 || strings.ContainsAny(sp.URL, "\x00\r\n") || len(sp.CAPEM) > 64<<10 {
		return ErrInvalid
	}
	if len(credential) > 512 || strings.ContainsAny(credential, "\x00\r\n") {
		return ErrInvalid
	}
	if create && credential == "" {
		return ErrInvalid
	}
	return nil
}

func (s *Store) SetFleetSpoke(actor string, sp FleetSpoke, credential string, create bool) error {
	sp.Key = strings.TrimSpace(sp.Key)
	sp.Name = strings.TrimSpace(sp.Name)
	sp.URL = strings.TrimSpace(sp.URL)
	if err := validFleetSpoke(sp, credential, create); err != nil {
		return err
	}
	now := time.Now().Unix()
	action := "fleet.spoke.configure"
	if create {
		action = "fleet.spoke.create"
	}
	s.vault.RLock()
	defer s.vault.RUnlock()
	return s.change(actor, action, sp.Key, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM fleet_spokes WHERE key=?)", sp.Key).Scan(&exists); err != nil {
			return err
		}
		if create && exists {
			return ErrDuplicate
		}
		if !create && !exists {
			return ErrMissing
		}
		if create {
			if _, err := tx.Exec("INSERT INTO fleet_spokes(key,name,url,allow_http,ca_pem,created,updated) VALUES(?,?,?,?,?,?,?)", sp.Key, sp.Name, sp.URL, sp.AllowHTTP, sp.CAPEM, now, now); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec("UPDATE fleet_spokes SET name=?,url=?,allow_http=?,ca_pem=?,updated=? WHERE key=?", sp.Name, sp.URL, sp.AllowHTTP, sp.CAPEM, now, sp.Key); err != nil {
				return err
			}
		}
		if credential != "" {
			return s.vault.put(tx, ref{"fleet-spoke", sp.Key, "credential"}, []byte(credential))
		}
		return nil
	})
}

func (s *Store) FleetSpoke(key string) (FleetSpoke, string, error) {
	var sp FleetSpoke
	var credential string
	s.vault.RLock()
	defer s.vault.RUnlock()
	tx, err := s.readDB.Begin()
	if err != nil {
		return sp, "", err
	}
	defer tx.Rollback()
	err = tx.QueryRow(`SELECT s.key,s.name,s.url,s.allow_http,s.ca_pem,
 EXISTS(SELECT 1 FROM secrets WHERE scope='fleet-spoke' AND owner=s.key AND field='credential'),s.created,s.updated
 FROM fleet_spokes s WHERE s.key=?`, key).Scan(&sp.Key, &sp.Name, &sp.URL, &sp.AllowHTTP, &sp.CAPEM, &sp.HasCredential, &sp.Created, &sp.Updated)
	if errors.Is(err, sql.ErrNoRows) {
		return FleetSpoke{}, "", ErrMissing
	}
	if err != nil {
		return FleetSpoke{}, "", err
	}
	raw, err := s.vault.get(tx, ref{"fleet-spoke", key, "credential"})
	if err != nil {
		return FleetSpoke{}, "", ErrMissing
	}
	credential = string(raw)
	return sp, credential, nil
}

func (s *Store) DeleteFleetSpoke(actor, key string) error {
	s.vault.RLock()
	defer s.vault.RUnlock()
	return s.change(actor, "fleet.spoke.remove", key, func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM secrets WHERE scope='fleet-spoke' AND owner=? AND field='credential'", key); err != nil {
			return err
		}
		res, err := tx.Exec("DELETE FROM fleet_spokes WHERE key=?", key)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}
