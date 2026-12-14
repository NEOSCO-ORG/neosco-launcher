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

	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/shirou/gopsutil/v4/disk"
)

var ErrBusy = errors.New("another application operation is in progress")
var ErrSpace = errors.New("not enough free space to stage a package")
var ErrApproval = errors.New("release approval does not match an eligible static package")
var commitPattern = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

type Approval struct {
	state.Release
	Create   bool   `json:"create"`
	App      string `json:"app"`
	Rollback int64  `json:"rollback"`
	SPA      bool   `json:"spa"`
	API      string `json:"api"`
}

func (h *Host) Deploy(ctx context.Context, actor state.Identity, env string, req Approval, transport http.RoundTripper) error {
	if !h.mu.TryLock() {
		return ErrBusy
	}
	defer h.mu.Unlock()
	if h.Address == "" || !actor.Global || actor.Disabled {
		return ErrAction
	}
	if err := h.db.CheckChannel(env, req.Channel); err != nil {
		return err
	}
	apps, err := h.db.Applications(env)
	if err != nil {
		return err
	}
	var a state.Application
	for _, item := range apps {
		if item.Key == req.App {
			a = item
		}
	}
	if req.Create {
		if a.Key != "" {
			return state.ErrDuplicate
		}
		a = state.Application{Environment: env, Key: req.App, Desired: state.Config{Kind: "static", SPA: req.SPA, API: req.API}}
		if err = validatePublic(a.Desired); err != nil {
			return err
		}
	}
	if a.Key == "" || a.Desired.Kind != "static" {
		return state.ErrMissing
	}
	if len(req.Required) > 31 {
		return ErrApproval
	}
	slices.Sort(req.Required)
	for i, k := range req.Required {
		if k == "" || k == req.Repository || i > 0 && k == req.Required[i-1] {
			return ErrApproval
		}
	}
	if a.Desired.Release != nil && !a.Desired.Release.SameBinding(req.Release) {
		return ErrApproval
	}
	src, token, err := h.db.SourceCredential(env, req.Source)
	if err != nil {
		return err
	}
	client, err := releases.New(src.URL, token, transport)
	if err != nil {
		return err
	}
	readRepo := func(repo string) (releases.Artifact, error) {
		idx, err := client.Read(ctx, repo, req.Channel)
		if err != nil {
			return releases.Artifact{}, err
		}
		if err = h.db.Remember(env, src, repo, req.Channel, idx.Sequence, idx.Digest); err != nil {
			return releases.Artifact{}, err
		}
		item, err := releases.Select(idx.Artifacts, req.Component, req.Variant, runtime.GOOS, runtime.GOARCH, req.Version, req.Channel != "stable")
		if err != nil {
			return item, err
		}
		if item.Kind != "static" || !item.Compatibility.Standalone {
			return item, ErrApproval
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
		first, err := readRepo(req.Repository)
		if err != nil {
			return first, err
		}
		for _, key := range req.Required {
			item, err := readRepo(key)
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
	history, err := h.db.History(env, a.Key)
	if err != nil {
		return err
	}
	if req.Rollback != 0 {
		var previous *state.Config
		for _, d := range history {
			if d.ID == req.Rollback && d.Release != nil && d.Release.Equal(req.Release) {
				config := d.Config
				previous = &config
			}
		}
		if previous == nil {
			return ErrApproval
		}
		a.Desired = *previous
		action = "rollback"
	}
	parent := filepath.Join(h.db.DataDir(), "packages")
	if err = os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	usage, err := disk.Usage(parent)
	if err != nil || usage.Free < uint64(releases.DefaultLimits.Expanded)+uint64(artifact.Size) {
		return ErrSpace
	}
	dir, err := client.Stage(ctx, parent, req.Repository, artifact, releases.DefaultLimits)
	if err != nil {
		return err
	}
	switched := false
	defer func() {
		if !switched {
			os.RemoveAll(dir)
		}
	}()
	a.Desired.Path = filepath.Base(dir)
	a.Desired.Release = &req.Release
	if err = h.ready(a.Desired); err != nil {
		return err
	}
	confirmed, err := read()
	if err != nil {
		return err
	}
	if confirmed != artifact {
		return ErrApproval
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	a.Active = &a.Desired
	if err = h.db.Publish(actor, a, src, action, req.Create); err != nil {
		return err
	}
	switched = true
	if req.Create {
		if err = h.RefreshRoutes(); err != nil {
			return err
		}
	}
	h.routesMu.Lock()
	h.routes[a.Prefix()] = a
	h.routesMu.Unlock()
	if len(history) == 3 {
		old := history[2].Config
		if old.Release != nil && filepath.IsLocal(old.Path) && filepath.Base(old.Path) == old.Path && strings.HasPrefix(old.Path, "release-") {
			os.RemoveAll(filepath.Join(parent, old.Path))
		}
	}
	return nil
}
