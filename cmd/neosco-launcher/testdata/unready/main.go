// This acceptance fixture passes the update self-check, commits one change
// to the disposable service database, then never becomes ready.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println("neosco-launcher 0.0.3")
		return
	}
	if err := run(); err != nil {
		os.Exit(1)
	}
}

func unready(ctx context.Context) error {
	args := os.Args[1:]
	if len(args) < 2 || args[len(args)-2] != "--data-dir" {
		return fmt.Errorf("expected a test directory")
	}
	data := args[len(args)-1]
	marker := filepath.Join(data, "test-candidate")
	if b, err := os.ReadFile(marker); err != nil || string(b) != "pending" {
		return fmt.Errorf("missing test marker")
	}
	db, err := state.Open(data, "")
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("tester", "discard", "Discard"); err != nil {
		return err
	}
	if err = os.WriteFile(marker, []byte("committed"), 0600); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Minute):
	}
	return nil
}
