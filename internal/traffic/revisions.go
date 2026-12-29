package traffic

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type PolicyFieldDiff struct {
	Field           string          `json:"field"`
	Before          json.RawMessage `json:"before,omitempty"`
	After           json.RawMessage `json:"after,omitempty"`
	BeforeInherited bool            `json:"beforeInherited,omitempty"`
	AfterInherited  bool            `json:"afterInherited,omitempty"`
}

type RevisionEntry struct {
	ID               int64             `json:"id"`
	Scope            string            `json:"scope"`
	Version          int               `json:"version"`
	Actor            string            `json:"actor"`
	CreatedAt        string            `json:"createdAt"`
	Action           string            `json:"action"`
	RestoredFrom     int               `json:"restoredFrom,omitempty"`
	PreviousSettings Patch             `json:"previousSettings"`
	Settings         Patch             `json:"settings"`
	Diff             []PolicyFieldDiff `json:"diff"`
}

type RevisionList struct {
	Scope     string          `json:"scope"`
	Revision  string          `json:"revision"`
	Revisions []RevisionEntry `json:"revisions"`
}

type RollbackInput struct {
	Action      string `json:"action"`
	Environment string `json:"environment"`
	App         string `json:"app"`
	Version     int    `json:"version"`
	Revision    string `json:"revision"`
}

type RollbackView struct {
	TargetVersion int               `json:"targetVersion"`
	Target        RevisionEntry     `json:"target"`
	Diff          []PolicyFieldDiff `json:"diff"`
	View          View              `json:"view"`
	Applied       *RevisionEntry    `json:"applied,omitempty"`
}

func parsePatch(raw string) Patch {
	if raw == "" {
		return Patch{}
	}
	var p Patch
	if err := json.Unmarshal([]byte(raw), &p); err != nil || p == nil {
		return Patch{}
	}
	return p
}

func canonicalJSON(raw json.RawMessage) []byte {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return bytes.TrimSpace(raw)
	}
	return buf.Bytes()
}

func diffPatches(before, after Patch) []PolicyFieldDiff {
	keys := make([]string, 0, len(before)+len(after))
	seen := make(map[string]struct{}, len(before)+len(after))
	for k := range before {
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	for k := range after {
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	diffs := []PolicyFieldDiff{}
	for _, k := range keys {
		bVal, hasBefore := before[k]
		aVal, hasAfter := after[k]
		if hasBefore && hasAfter && bytes.Equal(canonicalJSON(bVal), canonicalJSON(aVal)) {
			continue
		}
		d := PolicyFieldDiff{
			Field:           k,
			BeforeInherited: !hasBefore,
			AfterInherited:  !hasAfter,
		}
		if hasBefore {
			d.Before = slices.Clone(bVal)
		}
		if hasAfter {
			d.After = slices.Clone(aVal)
		}
		diffs = append(diffs, d)
	}
	return diffs
}

func toRevisionEntry(rev state.PolicyRevision) RevisionEntry {
	prev := parsePatch(rev.PreviousSettings)
	curr := parsePatch(rev.Settings)
	return RevisionEntry{
		ID:               rev.ID,
		Scope:            rev.Scope,
		Version:          rev.Version,
		Actor:            rev.Actor,
		CreatedAt:        rev.CreatedAt,
		Action:           rev.Action,
		RestoredFrom:     rev.RestoredFrom,
		PreviousSettings: prev,
		Settings:         curr,
		Diff:             diffPatches(prev, curr),
	}
}

func (e *Engine) scopeRoutes(env, app string) ([]state.Route, error) {
	routes, err := e.db.Routes()
	if err != nil {
		return nil, err
	}
	found := env == "" && app == ""
	affected := []state.Route{}
	for _, r := range routes {
		if env != "" && env != r.Environment || app != "" && app != r.App {
			continue
		}
		if r.Environment == env && r.App == app {
			found = true
		}
		affected = append(affected, r)
	}
	if !found {
		return nil, state.ErrMissing
	}
	return affected, nil
}

func (e *Engine) Revisions(env, app string) (RevisionList, error) {
	if _, err := e.scopeRoutes(env, app); err != nil {
		return RevisionList{}, err
	}
	key := scope(env, app)
	e.mu.RLock()
	layers := maps.Clone(e.layers)
	e.mu.RUnlock()
	_, current := resolveWithBundle(layers, env, app, e.activeWAFBundle())
	rows, err := e.db.PolicyRevisions(key, state.PolicyRevisionRetention)
	if err != nil {
		return RevisionList{}, err
	}
	entries := make([]RevisionEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, toRevisionEntry(row))
	}
	return RevisionList{
		Scope:     key,
		Revision:  current.Revision,
		Revisions: entries,
	}, nil
}

func (e *Engine) Rollback(actor string, input RollbackInput) (RollbackView, error) {
	if (input.Action != "preview" && input.Action != "apply") || input.Version <= 0 {
		return RollbackView{}, ErrPolicy
	}
	e.edit.Lock()
	defer e.edit.Unlock()

	affected, err := e.scopeRoutes(input.Environment, input.App)
	if err != nil {
		return RollbackView{}, err
	}
	key := scope(input.Environment, input.App)
	bundle := e.activeWAFBundle()
	_, current := resolveWithBundle(e.layers, input.Environment, input.App, bundle)
	if current.Revision != input.Revision {
		return RollbackView{}, ErrRevision
	}

	targetRev, err := e.db.PolicyRevision(key, input.Version)
	if err != nil {
		return RollbackView{}, err
	}
	raw := targetRev.Settings
	if raw == "" {
		raw = "{}"
	}
	_, targetPatch, err := mergeWithBundle(current.Inherited, key, raw, bundle)
	if err != nil {
		return RollbackView{}, err
	}
	canonicalRaw, err := json.Marshal(targetPatch)
	if err != nil {
		return RollbackView{}, ErrPolicy
	}

	next := maps.Clone(e.layers)
	if len(targetPatch) == 0 {
		delete(next, key)
	} else {
		next[key] = string(canonicalRaw)
	}
	_, proposed := resolveWithBundle(next, input.Environment, input.App, bundle)
	diff := diffPatches(current.Settings, targetPatch)

	result := RollbackView{
		TargetVersion: targetRev.Version,
		Target:        toRevisionEntry(targetRev),
		Diff:          diff,
	}

	if input.Action == "apply" {
		if len(diff) == 0 {
			return RollbackView{}, ErrPolicy
		}
		savedRev, err := e.db.SavePolicyRevision(actor, key, string(canonicalRaw), "rollback", targetRev.Version)
		if err != nil {
			return RollbackView{}, err
		}
		e.mu.Lock()
		e.layers, e.cache = next, policyCache{}
		e.mu.Unlock()
		applied := toRevisionEntry(savedRev)
		result.Applied = &applied
	} else {
		proposed.Revision = current.Revision
		if weaker(current.Effective, proposed.Effective) {
			proposed.Warning = "This rollback may allow traffic that the current policy restricts."
		}
	}

	proposed.Routes = affected
	proposed.Country = e.CountryStatus()
	proposed.CountryOptions = countryOptions()
	proposed.CRSRules = managedCatalog()
	proposed.WAFBundle = e.WAFStatus()
	proposed.WAFCategories = e.WAFCategories()
	result.View = proposed
	return result, nil
}
