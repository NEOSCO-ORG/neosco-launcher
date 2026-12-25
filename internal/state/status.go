package state

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

type StatusApplication struct {
	DisplayName string `json:"displayName,omitempty"`
	Label       string `json:"label,omitempty"`
	Key         string `json:"key"`
	Kind        string `json:"kind"`
	Visible     bool   `json:"visible"`
}
type StatusEnvironment struct {
	Key     string              `json:"key"`
	Name    string              `json:"name"`
	Visible bool                `json:"visible"`
	Apps    []StatusApplication `json:"apps"`
}
type StatusView struct {
	Enabled      bool                `json:"enabled"`
	Title        string              `json:"title"`
	Environments []StatusEnvironment `json:"environments"`
}
type StatusUpdate struct {
	Labels       map[string]string `json:"labels,omitempty"`
	Enabled      bool              `json:"enabled"`
	Title        string            `json:"title"`
	Environments []string          `json:"environments"`
	Applications []string          `json:"applications"`
}

func (s *Store) Status() (StatusView, error) {
	var out StatusView
	var enabled int
	if err := s.readDB.QueryRow("SELECT status_enabled,status_title FROM settings WHERE id=1").Scan(&enabled, &out.Title); err != nil {
		return out, err
	}
	out.Enabled = enabled != 0
	envs, err := s.Environments()
	if err != nil {
		return out, err
	}
	out.Environments = make([]StatusEnvironment, 0, len(envs))
	index := map[string]int{}
	for _, e := range envs {
		index[e.Key] = len(out.Environments)
		out.Environments = append(out.Environments, StatusEnvironment{Key: e.Key, Name: e.Name, Visible: e.StatusVisible, Apps: []StatusApplication{}})
	}
	rows, err := s.readDB.Query("SELECT environment,key,display_name,public_label,status_visible,json_extract(desired,'$.kind') FROM applications ORDER BY environment,key")
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var env string
		var a StatusApplication
		if err = rows.Scan(&env, &a.Key, &a.DisplayName, &a.Label, &a.Visible, &a.Kind); err != nil {
			return out, err
		}
		if i, ok := index[env]; ok {
			out.Environments[i].Apps = append(out.Environments[i].Apps, a)
		}
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func validStatusTitle(title string) bool {
	if title == "" || utf8.RuneCountInString(title) > 80 {
		return false
	}
	for _, r := range title {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

// SaveStatus replaces the title, global switch and visibility lists in one
// transaction. Database applications are not in the applications table and
// can never be selected.
func (s *Store) SaveStatus(actor string, u StatusUpdate) error {
	u.Title = strings.TrimSpace(u.Title)
	if !validStatusTitle(u.Title) {
		return ErrInvalid
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	envRows, err := tx.Query("SELECT key,status_visible FROM environments ORDER BY key")
	if err != nil {
		return err
	}
	type visibility struct {
		key     string
		label   string
		visible bool
	}
	var envs []visibility
	for envRows.Next() {
		var row visibility
		if err = envRows.Scan(&row.key, &row.visible); err != nil {
			envRows.Close()
			return err
		}
		envs = append(envs, row)
	}
	if err = envRows.Err(); err != nil {
		envRows.Close()
		return err
	}
	if err = envRows.Close(); err != nil {
		return err
	}
	appRows, err := tx.Query("SELECT environment,key,status_visible,public_label FROM applications ORDER BY environment,key")
	if err != nil {
		return err
	}
	var apps []visibility
	for appRows.Next() {
		var row visibility
		var app string
		if err = appRows.Scan(&app, &row.key, &row.visible, &row.label); err != nil {
			appRows.Close()
			return err
		}
		row.key = app + "/" + row.key
		apps = append(apps, row)
	}
	if err = appRows.Err(); err != nil {
		appRows.Close()
		return err
	}
	if err = appRows.Close(); err != nil {
		return err
	}
	envSet := map[string]bool{}
	for _, key := range u.Environments {
		envSet[key] = true
	}
	knownEnv := map[string]bool{}
	for _, row := range envs {
		knownEnv[row.key] = true
	}
	for key := range envSet {
		if !knownEnv[key] {
			return ErrInvalid
		}
	}
	appSet := map[string]bool{}
	for _, key := range u.Applications {
		appSet[key] = true
	}
	knownApp := map[string]bool{}
	for _, row := range apps {
		knownApp[row.key] = true
	}
	for key, label := range u.Labels {
		label = strings.TrimSpace(label)
		if !knownApp[key] || (label != "" && !validStatusTitle(label)) {
			return ErrInvalid
		}
	}
	for key := range appSet {
		if !knownApp[key] {
			return ErrInvalid
		}
	}
	res, err := tx.Exec("UPDATE settings SET status_enabled=?,status_title=? WHERE id=1", u.Enabled, u.Title)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrMissing
	}
	for _, row := range envs {
		want := envSet[row.key]
		if want == row.visible {
			continue
		}
		if _, err = tx.Exec("UPDATE environments SET status_visible=? WHERE key=?", want, row.key); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,'status.environment',?)", actor, row.key); err != nil {
			return err
		}
	}
	for _, row := range apps {
		want := appSet[row.key]
		label := row.label
		if value, set := u.Labels[row.key]; set {
			label = strings.TrimSpace(value)
		}
		if want == row.visible && label == row.label {
			continue
		}
		env, app, _ := strings.Cut(row.key, "/")
		if _, err = tx.Exec("UPDATE applications SET status_visible=?,public_label=? WHERE environment=? AND key=?", want, label, env, app); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,'status.application',?)", actor, row.key); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,'status.configure',?)", actor, fmt.Sprintf("%t/%s", u.Enabled, u.Title)); err != nil {
		return err
	}
	return tx.Commit()
}
