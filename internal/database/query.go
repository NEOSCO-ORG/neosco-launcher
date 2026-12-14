package database

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type Query struct {
	SQL     string `json:"sql"`
	Write   bool   `json:"write"`
	Limit   int    `json:"limit"`
	Timeout int    `json:"timeout"`
}
type Result struct {
	Columns   []string    `json:"columns"`
	Rows      [][]*string `json:"rows"`
	Truncated bool        `json:"truncated"`
	Affected  *int64      `json:"affected,omitempty"`
}

func (t Target) Schema(ctx context.Context) (Result, error) {
	query := "SELECT table_schema, table_name, column_name, data_type FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY table_schema,table_name,ordinal_position"
	switch t.Profile.Engine {
	case "sqlite":
		query = `SELECT s.name AS table_name,c.name AS column_name,c.type AS data_type FROM sqlite_schema s JOIN pragma_table_info(s.name) c WHERE s.type IN ('table','view') AND s.name NOT LIKE 'sqlite_%' ORDER BY s.name,c.cid`
	case "mysql", "mariadb":
		query = "SELECT TABLE_SCHEMA,TABLE_NAME,COLUMN_NAME,DATA_TYPE FROM information_schema.columns WHERE table_schema=DATABASE() ORDER BY table_name,ordinal_position"
	}
	return t.Run(ctx, Query{SQL: query, Limit: 5000})
}

func (t Target) Run(ctx context.Context, q Query) (Result, error) {
	result := Result{Columns: []string{}, Rows: [][]*string{}}
	if q.Limit == 0 {
		q.Limit = 500
	}
	if q.Timeout == 0 {
		q.Timeout = 30
	}
	text := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(q.SQL), ";"))
	words := strings.Fields(text)
	if len(words) == 0 || q.Limit < 1 || q.Limit > 5000 || q.Timeout < 1 || q.Timeout > 120 || strings.ContainsAny(text, ";\x00") {
		return result, state.ErrInvalid
	}
	verb := strings.ToUpper(words[0])
	switch verb {
	case "SELECT", "WITH":
	case "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP":
		if !q.Write {
			return result, state.ErrInvalid
		}
	default:
		return result, state.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(q.Timeout)*time.Second)
	defer cancel()
	db, err := t.open(!q.Write)
	if err != nil {
		return result, err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return result, ErrConnect
	}
	defer conn.Close()
	if t.Profile.Engine == "sqlite" {
		if err = restrict(conn); err != nil {
			return result, ErrConnect
		}
		if !q.Write {
			if _, err = conn.ExecContext(ctx, "PRAGMA query_only=1"); err != nil {
				return result, ErrConnect
			}
		}
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: !q.Write})
	if err != nil {
		return result, ErrConnect
	}
	defer tx.Rollback()
	if verb != "SELECT" && verb != "WITH" {
		change, err := tx.ExecContext(ctx, text)
		if err != nil {
			return result, queryError(ctx)
		}
		n, err := change.RowsAffected()
		if err != nil {
			return result, ErrQuery
		}
		result.Affected = &n
	} else {
		rows, err := tx.QueryContext(ctx, text)
		if err != nil {
			return result, queryError(ctx)
		}
		if err = collect(rows, q.Limit, &result); err != nil {
			rows.Close()
			if errors.Is(err, ErrLimit) {
				return Result{}, err
			}
			return Result{}, queryError(ctx)
		}
		if err = rows.Close(); err != nil {
			return Result{}, queryError(ctx)
		}
	}
	if q.Write {
		if err = tx.Commit(); err != nil {
			return Result{}, queryError(ctx)
		}
	}
	return result, nil
}

func queryError(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return ErrQuery
}
func collect(rows *sql.Rows, limit int, out *Result) error {
	names, err := rows.Columns()
	if err != nil {
		return err
	}
	if len(names) > 256 {
		return ErrLimit
	}
	out.Columns = names
	budget := 2 << 20
	values := make([]any, len(names))
	pointers := make([]any, len(names))
	for i := range names {
		pointers[i] = &values[i]
		budget -= len(names[i])
	}
	for rows.Next() {
		if len(out.Rows) >= limit {
			out.Truncated = true
			break
		}
		if err = rows.Scan(pointers...); err != nil {
			return err
		}
		row := make([]*string, len(names))
		for i, val := range values {
			budget -= 8
			if val == nil {
				continue
			}
			var str string
			switch v := val.(type) {
			case []byte:
				if len(v) > budget {
					return ErrLimit
				}
				str = string(v)
				if !utf8.ValidString(str) {
					str = "base64:" + base64.StdEncoding.EncodeToString(v)
				}
			case time.Time:
				str = v.Format(time.RFC3339Nano)
			default:
				str = fmt.Sprint(val)
			}
			budget -= len(str)
			if budget < 0 {
				return ErrLimit
			}
			row[i] = &str
		}
		if budget < 0 {
			return ErrLimit
		}
		out.Rows = append(out.Rows, row)
	}
	return rows.Err()
}
