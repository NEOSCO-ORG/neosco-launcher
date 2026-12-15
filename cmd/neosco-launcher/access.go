package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

var errAccessEngineUnreachable = errors.New("launcher management listener is unreachable")

func resetAdminAllowlist(ctx context.Context, dir string, out io.Writer) error {
	if _, err := os.Stat(filepath.Join(dir, "state.db")); err != nil {
		return errors.New("choose an existing data directory")
	}
	runtimePath := filepath.Join(dir, "runtime.json")
	if data, err := os.ReadFile(runtimePath); err == nil {
		var rt discovery
		if json.Unmarshal(data, &rt) == nil && rt.URL != "" && rt.LocalToken != "" {
			err = requestAllowlistReset(ctx, rt)
			if err == nil {
				fmt.Fprintln(out, "Restored the default loopback admin allowlist.")
				return nil
			}
			if !errors.Is(err, errAccessEngineUnreachable) {
				return err
			}
		}
	}
	db, err := state.Open(dir, "")
	if err != nil {
		return fmt.Errorf("cannot open launcher state; stop the launcher first if it owns this directory: %w", err)
	}
	defer db.Close()
	if err = db.SetAdminAllowlist("local-console", state.DefaultAdminAllowlist()); err != nil {
		return err
	}
	fmt.Fprintln(out, "Restored the default loopback admin allowlist.")
	return nil
}

func requestAllowlistReset(ctx context.Context, rt discovery) error {
	base, err := url.Parse(rt.URL)
	if err != nil || base.Host == "" {
		return errAccessEngineUnreachable
	}
	endpoint := strings.TrimRight(rt.URL, "/") + "/api/v1/access/allowlist/reset"
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader("{}"))
	if err != nil {
		return err
	}
	req.Header.Set("Origin", base.Scheme+"://"+base.Host)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Neosco-Local-Token", rt.LocalToken)
	client := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errAccessEngineUnreachable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNoContent || res.StatusCode == http.StatusOK {
		return nil
	}
	var problem struct{ Message string }
	_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&problem)
	if problem.Message != "" {
		return fmt.Errorf("launcher rejected allowlist reset: %s", problem.Message)
	}
	return fmt.Errorf("launcher rejected allowlist reset (status %d)", res.StatusCode)
}
