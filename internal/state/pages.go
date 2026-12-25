package state

import (
	"database/sql"
	"strconv"
)

type PageKey struct {
	Scope  string
	Status int
}

type Page struct {
	Template  string `json:"template"`
	Intercept bool   `json:"intercept"`
}

func (s *Store) Pages() (map[PageKey]Page, error) {
	rows, err := s.readDB.Query("SELECT scope,status,template,intercept FROM error_pages")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[PageKey]Page{}
	for rows.Next() {
		var k PageKey
		var p Page
		if err = rows.Scan(&k.Scope, &k.Status, &p.Template, &p.Intercept); err != nil {
			return nil, err
		}
		result[k] = p
	}
	return result, rows.Err()
}

func (s *Store) SavePage(actor string, k PageKey, p Page) error {
	return s.change(actor, "page.configure", k.Scope+"/"+strconv.Itoa(k.Status), func(tx *sql.Tx) error {
		if p == (Page{}) {
			_, err := tx.Exec("DELETE FROM error_pages WHERE scope=? AND status=?", k.Scope, k.Status)
			return err
		}
		_, err := tx.Exec(`INSERT INTO error_pages(scope,status,template,intercept) VALUES(?,?,?,?)
 ON CONFLICT(scope,status) DO UPDATE SET template=excluded.template,intercept=excluded.intercept`, k.Scope, k.Status, p.Template, p.Intercept)
		return err
	})
}
