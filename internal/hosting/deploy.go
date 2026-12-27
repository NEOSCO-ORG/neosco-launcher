package hosting

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/capacity"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

var ErrBusy = errors.New("another application operation is in progress")
var ErrSpace = errors.New("not enough free space to stage a package")
var ErrApproval = errors.New("release approval does not match an eligible package")
var commitPattern = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

var ErrDowntime = errors.New("this process requires a confirmed maintenance swap")
var ErrSchema = errors.New("confirm the configured database and a compatible data schema version")

type Approval struct {
	APIApp             string   `json:"apiApp,omitempty"`
	ExternalAPIVersion string   `json:"externalApiVersion,omitempty"`
	UseDefaults        []string `json:"useDefaults,omitempty"`
	Downtime           bool     `json:"downtime"`
	DatabaseReady      bool     `json:"databaseReady"`
	Schema             int      `json:"schema"`
	state.Release
	Create   bool   `json:"create"`
	App      string `json:"app"`
	Rollback int64  `json:"rollback"`
	SPA      bool   `json:"spa"`
	API      string `json:"api"`
}

func (h *Host) Deploy(ctx context.Context, actor state.Identity, env string, req Approval, transport http.RoundTripper) error {
	return h.deploy(ctx, actor, env, req, transport, nil)
}

// InspectDefaults shares package verification with deployment. The staged
// directory is discarded before the caller can authorize any changes.
func (h *Host) InspectDefaults(ctx context.Context, actor state.Identity, env string, req Approval, transport http.RoundTripper) (*ApplicationDefaults, error) {
	var preview *ApplicationDefaults
	err := h.deploy(ctx, actor, env, req, transport, &preview)
	return preview, err
}
func (h *Host) deploy(ctx context.Context, actor state.Identity, env string, req Approval, transport http.RoundTripper, preview **ApplicationDefaults) error {
	if (preview != nil || len(req.UseDefaults) > 0) && (!actor.Global || req.Rollback != 0 || req.Create) {
		return ErrApproval
	}
	if preview == nil {
		if h.locks.isBusy(env, req.App) {
			return ErrBusy
		}
		endDeploy, ok := h.locks.tryStartDeploy(env, req.App)
		if !ok {
			return ErrBusy
		}
		defer endDeploy()
	}
	role := actor.Role(env)
	if len(req.Required) > 31 {
		return ErrApproval
	}
	slices.Sort(req.Required)
	for i, k := range req.Required {
		if k == "" || k == req.Repository || i > 0 && k == req.Required[i-1] {
			return ErrApproval
		}
	}
	prepareApp := func() (state.Application, []state.Application, []state.Deployment, error) {
		if h.Paused(env) || h.Address == "" || role != "operator" && role != "admin" || !actor.Global && req.Create {
			return state.Application{}, nil, nil, ErrAction
		}
		if err := h.db.CheckChannel(env, req.Channel); err != nil {
			return state.Application{}, nil, nil, err
		}
		apps, err := h.db.Applications(env)
		if err != nil {
			return state.Application{}, nil, nil, err
		}
		var a state.Application
		for _, item := range apps {
			if item.Key == req.App {
				a = item
			}
		}
		if req.Create {
			if a.Key != "" {
				return state.Application{}, nil, nil, state.ErrDuplicate
			}
			a = state.Application{Environment: env, Key: req.App, RetainArtifacts: 3, Desired: state.Config{Kind: "static", SPA: req.SPA, API: req.API}}
			if err = validatePublic(a.Desired); err != nil {
				return state.Application{}, nil, nil, err
			}
		}
		if a.RetainArtifacts < 1 {
			a.RetainArtifacts = 3
		}
		if a.Key == "" || (a.Desired.Kind != "static" && a.Desired.Kind != "process") {
			return state.Application{}, nil, nil, state.ErrMissing
		}
		if a.Desired.Kind != "process" && (preview != nil || len(req.UseDefaults) > 0) {
			return state.Application{}, nil, nil, ErrApproval
		}
		if (req.APIApp != "" || req.API != "" || req.ExternalAPIVersion != "") && (!actor.Global || req.Rollback != 0 || a.Desired.Kind != "static") {
			return state.Application{}, nil, nil, ErrApproval
		}
		if a.Stopping {
			return state.Application{}, nil, nil, ErrAction
		}
		if a.Desired.Release != nil && !a.Desired.Release.SameBinding(req.Release) {
			return state.Application{}, nil, nil, ErrApproval
		}
		// Scoped operators may reuse an existing approval only. Validate it
		// before consulting a source and never use a submitted launch definition.
		history, err := h.db.History(env, a.Key)
		if err != nil {
			return state.Application{}, nil, nil, err
		}
		if !actor.Global {
			if !a.InstalledUnchanged(history) || req.API != "" || req.SPA {
				return state.Application{}, nil, nil, ErrApproval
			}
			approved := false
			for i, d := range history {
				if (req.Rollback == d.ID || req.Rollback == 0 && i == 0) && d.Release != nil && d.Release.Equal(req.Release) {
					approved = true
					break
				}
			}
			if !approved {
				return state.Application{}, nil, nil, ErrApproval
			}
		}
		return a, apps, history, nil
	}
	a, apps, history, err := prepareApp()
	if err != nil {
		return err
	}
	src, token, err := h.db.SourceCredential(env, req.Source)
	if err != nil {
		return err
	}
	req.Source = src.Name
	client, err := releases.Open(src.URL, token, src.Repository, transport)
	if err != nil {
		return err
	}
	repos := make([]string, 0, 1+len(req.Required))
	repos = append(repos, req.Repository)
	repos = append(repos, req.Required...)
	checkRepo := func(repo string, idx releases.Index) (releases.Artifact, error) {
		if err := h.db.Remember(env, src, repo, req.Channel, idx.Sequence, idx.Digest); err != nil {
			return releases.Artifact{}, err
		}
		item, err := releases.Select(idx.Artifacts, req.Component, req.Variant, runtime.GOOS, runtime.GOARCH, req.Version, req.Channel != "stable")
		if err != nil {
			return item, err
		}
		if item.Kind != a.Desired.Kind {
			return item, ErrApproval
		}
		if preview == nil && !item.Compatibility.Standalone {
			if item.Kind != "process" || !req.DatabaseReady || item.Compatibility.Minimum <= 0 || req.Schema < item.Compatibility.Minimum || req.Schema > item.Compatibility.Maximum {
				return item, ErrSchema
			}
		}
		if req.Channel == "stable" && item.Source.Ref != "refs/heads/main" {
			return item, ErrApproval
		}
		if item.Source.ID == "" || item.Source.Ref == "" || !commitPattern.MatchString(item.Source.Commit) {
			return item, ErrApproval
		}
		if item.Source.Commit != req.Commit || item.SHA != req.SHA || item.Version != req.Version {
			if repo != req.Repository {
				return item, releases.ErrConflict
			}
			return item, ErrApproval
		}
		return item, nil
	}
	read := func() (releases.Artifact, error) {
		indices, err := client.ReadMany(ctx, repos, req.Channel)
		if err != nil {
			return releases.Artifact{}, err
		}
		first, err := checkRepo(repos[0], indices[0])
		if err != nil {
			return first, err
		}
		for i := 1; i < len(repos); i++ {
			item, err := checkRepo(repos[i], indices[i])
			if err != nil {
				return first, err
			}
			// The storage layout may differ but the resolved release must agree.
			item.Path = first.Path
			if item != first {
				return first, releases.ErrConflict
			}
		}
		return first, nil
	}
	artifact, err := read()
	if err != nil {
		return err
	}
	action := "install"
	applyRollback := func(target *state.Application, entries []state.Deployment) error {
		if req.Rollback == 0 {
			return nil
		}
		var previous *state.Config
		for _, d := range entries {
			if d.ID == req.Rollback && d.Release != nil && d.Release.Equal(req.Release) {
				config := d.Config
				previous = &config
			}
		}
		if previous == nil {
			return ErrApproval
		}
		target.Desired = *previous
		action = "rollback"
		return nil
	}
	if err = applyRollback(&a, history); err != nil {
		return err
	}
	if a.Desired.Kind == "static" {
		if err = h.bindAPI(&a, apps, req, artifact.Compatibility.API, actor.Global); err != nil {
			return err
		}
	}
	parent := filepath.Join(h.db.DataDir(), "packages")
	if err = os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	policy, err := capacity.Read()
	if err != nil {
		return err
	}
	limits := releases.Limits{Download: policy.DownloadMiB << 20, Expanded: policy.ExpandedMiB << 20, Files: int(policy.Files)}
	if artifact.Size > limits.Download {
		return releases.ErrLimit
	}
	if !capacity.Available(parent, limits.Expanded+artifact.Size) {
		return ErrSpace
	}
	dir, err := client.Stage(ctx, parent, req.Repository, artifact, limits)
	if err != nil {
		return err
	}
	switched := false
	defer func() {
		if !switched {
			os.RemoveAll(dir)
		}
	}()
	var defaults *ApplicationDefaults
	if artifact.Kind == "process" {
		defaults, err = readDefaults(dir, artifact.Compatibility)
		if err != nil {
			return err
		}
		if preview != nil {
			*preview = defaults
			return nil
		}
	}
	unlock, ok := h.locks.tryLockApp(env, req.App)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	a, apps, history, err = prepareApp()
	if err != nil {
		return err
	}
	if artifact.Kind != a.Desired.Kind {
		return ErrApproval
	}
	if err = applyRollback(&a, history); err != nil {
		return err
	}
	a.Desired.Release = &req.Release
	if artifact.Kind == "process" {
		if err = applyDefaults(&a.Desired, defaults, req.UseDefaults); err != nil {
			return err
		}
		if err = h.bindAPI(&a, apps, req, artifact.Compatibility.API, actor.Global); err != nil {
			return err
		}
		if defaults != nil && len(defaults.Required) > 0 {
			values, err := h.db.ProcessSecrets(a)
			if err != nil {
				return err
			}
			for _, name := range defaults.Required {
				if a.Desired.Variables[name] == "" && values[name] == "" {
					return ErrRequiredVariable
				}
			}
		}
		a.Desired.Package = filepath.Base(dir)
		a.Desired.ReleaseParallel = artifact.Compatibility.Parallel
		if err = validateInputs(dir, a.Desired.Args); err != nil {
			return err
		}
		if err = h.checkLaunch(a.Desired); err != nil {
			return err
		}
	} else {
		if err = h.bindAPI(&a, apps, req, artifact.Compatibility.API, actor.Global); err != nil {
			return err
		}
		a.Desired.Path = filepath.Base(dir)
		if err = h.ready(a.Desired); err != nil {
			return err
		}
	}
	recheck := func() error {
		current, err := read()
		if err != nil {
			return err
		}
		if current != artifact {
			return ErrApproval
		}
		return ctx.Err()
	}
	if err = recheck(); err != nil {
		return err
	}
	if artifact.Kind == "process" {
		pub := state.Publication{Actor: actor, Source: src, Action: action}
		err = h.deployProcess(&a, &pub, req.Downtime, recheck)
		if err != nil && err != ErrCleanup {
			return err
		}
		switched = true
	} else {
		h.apiLinkMu.Lock()
		freshApps, linkErr := h.db.Applications(env)
		if linkErr == nil {
			linkErr = checkAPILinks(a, freshApps)
		}
		if linkErr == nil {
			a.Active = &a.Desired
			linkErr = h.db.Publish(actor, a, src, action, req.Create)
		}
		h.apiLinkMu.Unlock()
		if linkErr != nil {
			return linkErr
		}
		switched = true
		if req.Create {
			if err = h.RefreshRoutes(); err != nil {
				return err
			}
		}
		h.routesMu.Lock()
		prev, hadPrev := h.routes[a.Prefix()]
		h.routes[a.Prefix()] = a
		h.routesMu.Unlock()
		h.versionedAssets.invalidate(a.Prefix())
		if hadPrev && prev.Active != nil && prev.Active.Kind == "static" && prev.Active.Path != a.Active.Path {
			h.rootCache.evict(rootKey(*prev.Active), false)
		}
	}
	protect := map[string]bool{}
	for _, current := range []*state.Config{&a.Desired, a.Active} {
		if current != nil {
			protect[artifactName(*current)] = true
		}
	}
	if len(history) > 0 {
		kept := min(a.RetainArtifacts-1, len(history))
		for _, entry := range history[:kept] {
			protect[artifactName(entry.Config)] = true
		}
	}
	if len(history) >= a.RetainArtifacts {
		for _, entry := range history[a.RetainArtifacts-1:] {
			h.removeArtifact(entry.Config, protect)
		}
	}
	return err
}

func artifactName(c state.Config) string {
	if c.Kind == "process" {
		return c.Package
	}
	return c.Path
}

func (h *Host) removeArtifact(c state.Config, protect map[string]bool) {
	name := artifactName(c)
	if c.Release == nil || name == "" || protect[name] || !filepath.IsLocal(name) || filepath.Base(name) != name || !strings.HasPrefix(name, "release-") {
		return
	}
	done := h.rootCache.beginRemove(rootCacheKey{release: true, path: name})
	defer done()
	if err := os.RemoveAll(filepath.Join(h.db.DataDir(), "packages", name)); err != nil {
		h.db.RecordOutcome("launcher", "deployment.cleanup-failed", name, state.OutcomeFailure)
	}
}

// SetRetention applies a new installed-version limit and removes older
// deployment records and their release directories immediately.
func (h *Host) SetRetention(actor, env, key string, retain int) error {
	unlock, ok := h.locks.tryLockApp(env, key)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	removed, err := h.db.SetRetention(actor, env, key, retain)
	if err != nil {
		return err
	}
	h.versionedAssets.invalidate("/" + env + "/" + key + "/")
	if len(removed) == 0 {
		return nil
	}
	protect := map[string]bool{}
	apps, err := h.db.Applications(env)
	if err != nil {
		h.db.RecordOutcome("launcher", "deployment.cleanup-failed", env+"/"+key, state.OutcomeFailure)
		return nil
	}
	for _, a := range apps {
		if a.Key != key {
			continue
		}
		protect[artifactName(a.Desired)] = true
		if a.Active != nil {
			protect[artifactName(*a.Active)] = true
		}
	}
	for _, old := range removed {
		h.removeArtifact(old.Config, protect)
	}
	return nil
}

// The executable and argument list must be explicitly approved by the operator.
func (h *Host) deployProcess(a *state.Application, pub *state.Publication, downtime bool, recheck func() error) error {
	actor := pub.Actor.Username
	action := "start"
	if a.Active != nil {
		if !alive(a.Process) {
			return ErrIdentity
		}
		if a.Desired.CanOverlap() && a.Active.CanOverlap() {
			action = "reload"
		} else {
			if !downtime {
				return ErrDowntime
			}
			return h.swap(a, pub, recheck)
		}
	}
	if err := h.start(actor, a, pub, recheck); err != nil {
		return err
	}
	return h.activate(actor, *a, action)
}
func (h *Host) swap(a *state.Application, pub *state.Publication, recheck func() error) error {
	actor := pub.Actor.Username
	prior := *a
	prior.Desired = *a.Active
	held := prior
	held.Maintenance = true
	if err := h.db.Transition(actor, held, "maintenance-swap"); err != nil {
		return err
	}
	if err := h.activate(actor, held, "hold"); err != nil {
		return err
	}
	if err := h.retire(prior.Process, prior.Supervision); err != nil {
		return err
	}
	held.Active = nil
	held.Process = state.Process{}
	if err := h.db.Transition(actor, held, "swap-stopped"); err != nil {
		return err
	}
	a.Process = state.Process{}
	a.Active = nil
	err := h.start(actor, a, pub, recheck)
	if err == nil {
		return h.activate(actor, *a, "start")
	}
	// Candidate never became active. Restore the prior settings with current grants.
	prior.Active = nil
	prior.Process = state.Process{}
	if recoveryErr := h.start(actor, &prior, nil, nil); recoveryErr != nil {
		h.db.RecordOutcome(actor, "deployment.recovery-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
		return ErrStart
	}
	if recoveryErr := h.activate(actor, prior, "start"); recoveryErr != nil {
		return recoveryErr
	}
	return err
}

func validateInputs(dir string, args []string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ErrConfiguration
	}
	defer root.Close()
	found := false
	for _, arg := range args {
		file, ok := strings.CutPrefix(arg, "{release}/")
		if !ok {
			continue
		}
		entry, err := openFile(root, file)
		if err != nil {
			return ErrApproval
		}
		entry.Close()
		found = true
	}
	if !found {
		return ErrApproval
	}
	return nil
}
