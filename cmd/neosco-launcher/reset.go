package main

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/traffic"
)

// resetOverride runs with the offline engine lock. Read the original patch
// directly because a malformed field is absent from the resolved view.
func resetOverride(db *state.Store, scope, field string) error {
	if scope == "" || field == "" {
		return errors.New("specify an exact --scope and --field")
	}
	policies, err := db.Policies()
	if err != nil {
		return err
	}
	var patch traffic.Patch
	if json.Unmarshal([]byte(policies[scope]), &patch) != nil || patch[field] == nil {
		return errors.New("traffic override not found or unreadable")
	}
	env, app, hasApp := strings.Cut(scope, "/")
	if env == "" || hasApp && app == "" || strings.Contains(app, "/") {
		return state.ErrInvalid
	}
	if scope == "*" {
		env = ""
	}
	engine, err := traffic.New(db)
	if err != nil {
		return err
	}
	in := traffic.Input{Action: "inspect", Environment: env, App: app}
	current, err := engine.Edit("local-console", in)
	if err != nil {
		return err
	}
	delete(patch, field)
	in.Action, in.Settings, in.Revision = "save", patch, current.Revision
	_, err = engine.Edit("local-console", in)
	return err
}
