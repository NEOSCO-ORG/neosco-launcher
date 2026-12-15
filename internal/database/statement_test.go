package database

import (
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"path/filepath"
	"testing"
)

func TestSingleQueryWithCommentsAndLiterals(t *testing.T) {
	target := Target{Profile: state.Database{Key: "storage", Engine: "sqlite"}, Path: filepath.Join(t.TempDir(), "data.db")}
	if err := target.Check(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"SELECT 'one;two' AS example", "-- Example\nSELECT 1", "/* totals */ SELECT 2;", "SELECT 3; -- end", "SELECT 'a'';b' AS [semi;colon]; /* end */"} {
		got, err := target.Run(t.Context(), Query{SQL: s})
		if err != nil || len(got.Rows) != 1 {
			t.Errorf("single query %q refused: %v", s, err)
		}
	}

	for _, s := range []string{"-- only", "SELECT 1; SELECT 2", "SELECT 1;;", "SELECT 'unfinished", "/* unfinished", "SELECT 1; /* x */ SELECT 2"} {
		if _, err := target.Run(t.Context(), Query{SQL: s}); err != state.ErrInvalid {
			t.Errorf("unexpected validation for %q: %v", s, err)
		}
	}
}
