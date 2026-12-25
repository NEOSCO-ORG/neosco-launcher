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
	case "sqlserver":
		query = "SELECT TABLE_SCHEMA,TABLE_NAME,COLUMN_NAME,DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA NOT IN ('sys','INFORMATION_SCHEMA','guest') ORDER BY TABLE_SCHEMA,TABLE_NAME,ORDINAL_POSITION"
	case "oracle":
		query = "SELECT USER AS table_schema,TABLE_NAME,COLUMN_NAME,DATA_TYPE FROM USER_TAB_COLUMNS ORDER BY TABLE_NAME,COLUMN_ID"
	}
	return t.Run(ctx, Query{SQL: query, Limit: 5000})
}

// statementTokens finds unquoted words in one statement. Only comments
// and whitespace may follow the final separator.
func statementTokens(text, engine string) ([]string, string) {
	if strings.IndexByte(text, 0) >= 0 {
		return nil, ""
	}
	end := len(text)
	var tokens []string
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f':
			i++
		case c == '-' && i+1 < len(text) && text[i+1] == '-':
			i += 2
			for i < len(text) && text[i] != '\n' && text[i] != '\r' {
				i++
			}
		case c == '/' && i+1 < len(text) && text[i+1] == '*':
			i += 2
			depth := 1
			for i < len(text) && depth > 0 {
				if (engine == "sqlserver" || engine == "postgres") && i+1 < len(text) && text[i] == '/' && text[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < len(text) && text[i] == '*' && text[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			if depth != 0 {
				return nil, ""
			}
		case i > end:
			return nil, ""
		case c == ';':
			if len(tokens) == 0 {
				return nil, ""
			}
			end = i
			i++
		case engine == "oracle" && oracleQuotePrefix(text, i) > 0:
			if len(tokens) == 0 {
				return nil, ""
			}
			prefix := oracleQuotePrefix(text, i)
			delimIdx := i + prefix
			if delimIdx >= len(text) {
				return nil, ""
			}
			delim := text[delimIdx]
			if delim < 0x21 || delim > 0x7e {
				return nil, ""
			}
			closing := delim
			switch delim {
			case '[':
				closing = ']'
			case '(':
				closing = ')'
			case '{':
				closing = '}'
			case '<':
				closing = '>'
			}
			i = delimIdx + 1
			for {
				if i+1 >= len(text) {
					return nil, ""
				}
				if text[i] == closing && text[i+1] == '\'' {
					i += 2
					break
				}
				i++
			}
		case c == '\'' || c == '"' || c == '`' && (engine == "sqlite" || engine == "mysql" || engine == "mariadb") || c == '[' && (engine == "sqlite" || engine == "sqlserver"):
			if len(tokens) == 0 {
				return nil, ""
			}
			quote := c
			if c == '[' {
				quote = ']'
			}
			i++
			for {
				if i >= len(text) {
					return nil, ""
				}
				i++
				if text[i-1] != quote {
					continue
				}
				if i < len(text) && text[i] == quote && (quote != ']' || engine == "sqlserver") {
					i++
					continue
				}
				break
			}
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_':
			start := i
			for i < len(text) {
				if isIdentChar(text[i]) {
					i++
				} else {
					break
				}
			}
			tokens = append(tokens, strings.ToUpper(text[start:i]))
		default:
			if len(tokens) == 0 {
				return nil, ""
			}
			i++
		}
	}
	return tokens, strings.TrimSpace(text[:end])
}

func isIdentChar(ch byte) bool {
	return ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '$' || ch == '#'
}

func oracleQuotePrefix(text string, i int) int {
	if i > 0 && isIdentChar(text[i-1]) {
		return 0
	}
	c := text[i]
	if (c == 'q' || c == 'Q') && i+1 < len(text) && text[i+1] == '\'' {
		return 2
	}
	if (c == 'n' || c == 'N') && i+2 < len(text) && (text[i+1] == 'q' || text[i+1] == 'Q') && text[i+2] == '\'' {
		return 3
	}
	return 0
}

func safeTokens(tokens []string) bool {
	forbidden := map[string]bool{
		"INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true, "INTO": true,
		"CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true, "RENAME": true,
		"GRANT": true, "REVOKE": true, "DENY": true, "EXEC": true, "EXECUTE": true,
		"BACKUP": true, "RESTORE": true, "DBCC": true, "CALL": true, "COMMIT": true,
		"ROLLBACK": true, "SAVEPOINT": true, "BEGIN": true, "SET": true, "USE": true,
		"SHUTDOWN": true, "OPENROWSET": true, "OPENQUERY": true, "WRITETEXT": true,
		"UPDATETEXT": true,
	}
	for _, token := range tokens {
		if forbidden[token] {
			return false
		}
	}
	return true
}

func (t Target) Run(ctx context.Context, q Query) (Result, error) {
	result := Result{Columns: []string{}, Rows: [][]*string{}}
	if q.Limit == 0 {
		q.Limit = 500
	}
	if q.Timeout == 0 {
		q.Timeout = 30
	}
	words, text := statementTokens(q.SQL, t.Profile.Engine)
	if len(words) == 0 || q.Limit < 1 || q.Limit > 5000 || q.Timeout < 1 || q.Timeout > 120 {
		return result, state.ErrInvalid
	}
	verb := words[0]
	switch verb {
	case "SELECT", "WITH":
	case "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP":
		if !q.Write {
			return result, ErrReadOnly
		}
	default:
		return result, state.ErrInvalid
	}
	noReadOnlyTx := t.Profile.Engine == "sqlserver" || t.Profile.Engine == "oracle"
	if !q.Write && noReadOnlyTx && !safeTokens(words) {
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
	readOnlyTx := !q.Write && !noReadOnlyTx
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnlyTx})
	if err != nil {
		return result, ErrConnect
	}
	defer tx.Rollback()
	if t.Profile.Engine == "oracle" && !q.Write {
		if _, err = tx.ExecContext(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			return result, ErrConnect
		}
	}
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
