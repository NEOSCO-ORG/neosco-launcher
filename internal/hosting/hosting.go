// Package hosting manages the loopback application listener independently of administration.
package hosting

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/telemetry"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/traffic"
)

type Host struct {
	manualAtBoot    map[string]state.Process
	failures        sync.Map
	starting        sync.Map
	failedStarts    sync.Map
	paused          map[string]bool
	samplesMu       sync.Mutex
	samples         map[string]healthSample
	Telemetry       telemetry.Exporter
	metrics         counters
	windowsMu       sync.Mutex
	windows         []state.Window
	Traffic         *traffic.Engine
	dedicatedMu     sync.Mutex
	dedicated       map[int]*http.Server
	closed          bool
	routingMu       sync.Mutex
	mapping         routing
	TLS             *Certificate
	db              *state.Store
	Address         string
	locks           lifecycleLocks
	apiLinkMu       sync.Mutex
	portsMu         sync.Mutex
	reservedPorts   map[int]bool
	captureMu       sync.Mutex
	captureImage    string
	routesMu        sync.RWMutex
	routes          map[string]state.Application
	requests        map[string]*sync.WaitGroup
	liveness        livenessTracker
	stateDir        string
	rootCache       staticRootCache
	versionedAssets versionedAssetCache
}

var ErrConfiguration = errors.New("invalid application settings")
var ErrAction = errors.New("invalid application transition")

func New(db *state.Store, addr string) (*Host, error) {
	h := &Host{manualAtBoot: make(map[string]state.Process), samples: map[string]healthSample{}, dedicated: map[int]*http.Server{}, reservedPorts: map[int]bool{}, db: db, Address: addr, routes: map[string]state.Application{}, requests: map[string]*sync.WaitGroup{}}
	if stateDir, err := filepath.Abs(db.DataDir()); err == nil {
		if resolved, err := filepath.EvalSymlinks(stateDir); err == nil {
			h.stateDir = resolved
		}
	}
	db.OnClose(func() {
		h.rootCache.closeAll()
		h.versionedAssets.clear()
	})
	policy, err := traffic.New(db)
	if err != nil {
		return nil, err
	}
	h.Traffic = policy
	h.Telemetry.Load(db)
	h.Traffic.OnSecurityEvent(func(ev traffic.Event) {
		var matches []telemetry.SecurityMatch
		if len(ev.Matches) > 0 {
			matches = make([]telemetry.SecurityMatch, len(ev.Matches))
			for i, m := range ev.Matches {
				matches[i] = telemetry.SecurityMatch{ID: m.ID, Score: m.Score, Target: m.Target}
			}
		}
		h.Telemetry.RecordSecurity(telemetry.SecurityEvent{
			At:          time.UnixMilli(ev.At),
			Environment: ev.Environment,
			App:         ev.App,
			Action:      ev.Action,
			Stage:       ev.Stage,
			Reason:      ev.Reason,
			ClientHash:  ev.Client,
			Method:      ev.Method,
			Path:        ev.Path,
			Host:        ev.Host,
			Status:      ev.Status,
			Country:     ev.Country,
			Score:       ev.Score,
			Threshold:   ev.Threshold,
			Matches:     matches,
		})
	})
	environments, err := db.Environments()
	if err != nil {
		return nil, err
	}
	h.paused = map[string]bool{}
	for _, e := range environments {
		h.paused[e.Key] = e.Paused
	}
	apps, err := db.Applications("")
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		if a.Desired.Kind == "process" {
			if err := h.reconcile(a); err != nil {
				db.RecordOutcome("launcher", "process.cleanup-pending", a.Environment+"/"+a.Key, state.OutcomeFailure)
			}
			if a.Stopping && exited(a.Process) {
				if err := h.finishStop("launcher", &a); err != nil {
					db.RecordOutcome("launcher", "process.stop-pending", a.Environment+"/"+a.Key, state.OutcomeFailure)
				}
			}
			h.requests[a.Prefix()] = new(sync.WaitGroup)
		}
		if a.Active != nil || a.Maintenance {
			h.routes[a.Prefix()] = a
		}
	}
	if err = h.refreshWindows(); err != nil {
		return nil, err
	}
	return h, h.RefreshRoutes()
}
func (h *Host) Configure(actor, env, key string, c state.Config, create bool) error {
	unlock, ok := h.locks.tryLockApp(env, key)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	if c.Release != nil || c.Package != "" || c.ReleaseParallel || c.APIVersion != "" || c.APIApp != "" {
		return ErrConfiguration
	}
	if c.Kind == "process" {
		if err := h.checkLaunch(c); err != nil {
			return err
		}
		if err := h.db.ConfigureApp(actor, env, key, c, create); err != nil {
			return err
		}
		return h.RefreshRoutes()
	}
	if c.DataDir != "" || c.WorkingDir != "" || c.Logging != nil || c.Probe != "" || c.Parallel || len(c.Args) > 0 || c.Health != "" || c.Kind != "static" || !filepath.IsAbs(c.Path) {
		return ErrConfiguration
	}
	if err := validatePublic(c); err != nil {
		return err
	}
	if err := h.ready(c); err != nil {
		return err
	}
	if err := h.db.ConfigureApp(actor, env, key, c, create); err != nil {
		return err
	}
	return h.RefreshRoutes()
}

func (h *Host) Change(actor, env, key, action string) error {
	unlock, ok := h.locks.tryLockApp(env, key)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	if action == "keep-stopped" {
		return h.db.KeepStopped(actor, env, key)
	}
	if h.Paused(env) {
		return ErrAction
	}
	return h.changeLocked(actor, env, key, action)
}

func (h *Host) changeLocked(actor, env, key, action string) error {
	apps, err := h.db.Applications(env)
	if err != nil {
		return err
	}
	for _, a := range apps {
		if a.Key != key {
			continue
		}
		if action == "hold" && (a.Desired.Probe == "process" || a.Active != nil && a.Active.Probe == "process") {
			return ErrAction
		}
		if a.Stopping && action != "stop" {
			return ErrAction
		}
		if action == "start" || action == "reload" {
			if a.Desired.Path == "" {
				return ErrAction
			}
			if a.Desired.Release != nil {
				if action != "start" || a.Active != nil || h.Address == "" {
					return ErrAction
				}
				history, err := h.db.History(env, key)
				if err != nil {
					return err
				}
				if !a.InstalledUnchanged(history) {
					return ErrAction
				}
				a.Resume = &history[0].Config
				return h.resumeApp(actor, a)
			}
		}
		if a.Active == nil && (action == "hold" || action == "resume") {
			if a.Maintenance == (action == "hold") {
				return ErrAction
			}
			a.Maintenance = action == "hold"
			if err = h.db.Transition(actor, a, action); err != nil {
				return err
			}
			return h.activate(actor, a, action)
		}
		if a.Desired.Kind == "process" {
			switch action {
			case "start", "reload":
				if action == "reload" && (a.Active == nil || !a.Active.CanOverlap() || !a.Desired.CanOverlap() || !alive(a.Process)) {
					return ErrAction
				}
				if action == "start" && a.Active != nil || h.Address == "" {
					return ErrAction
				}
				if err = h.start(actor, &a, nil, nil); err != nil {
					return err
				}
			case "stop":
				if a.Active == nil {
					return ErrAction
				}
				if !a.Stopping {
					if err = h.db.BeginStop(actor, a); err != nil {
						return err
					}
					a.Stopping = true
					if err = h.activate(actor, a, "stopping"); err != nil {
						return err
					}
				}
				if err = h.finishStop(actor, &a); err != nil {
					return err
				}
			case "hold", "resume":
				if a.Active == nil || a.Maintenance == (action == "hold") || action == "resume" && !available(a) {
					return ErrAction
				}
				a.Maintenance = action == "hold"
				if err = h.db.Transition(actor, a, action); err != nil {
					return err
				}
			default:
				return ErrAction
			}
		} else {
			switch action {
			case "start", "reload":
				if (action == "start") != (a.Active == nil) {
					return ErrAction
				}
				if h.Address == "" {
					return ErrAction
				}
				if err = h.ready(a.Desired); err != nil {
					return err
				}
				a.Active = &a.Desired
			case "stop":
				if a.Active == nil {
					return ErrAction
				}
				a.Active = nil
			case "hold", "resume":
				if a.Active == nil || a.Maintenance == (action == "hold") {
					return ErrAction
				}
				if action == "resume" && h.ready(*a.Active) != nil {
					return ErrConfiguration
				}
				a.Maintenance = action == "hold"
			default:
				return ErrAction
			}
			if err = h.db.Transition(actor, a, action); err != nil {
				return err
			}
		}
		return h.activate(actor, a, action)
	}

	return state.ErrMissing
}

func (h *Host) finishStop(actor string, a *state.Application) error {
	if err := h.retire(a.Process, a.Supervision); err != nil {
		return err
	}
	stopped := *a
	stopped.Process = state.Process{}
	stopped.Active = nil
	stopped.Stopping = false
	if err := h.db.Transition(actor, stopped, "stop"); err != nil {
		return err
	}
	*a = stopped
	return nil
}

func (h *Host) ready(c state.Config) error {
	root, err := h.siteRoot(c)
	if err != nil {
		return ErrConfiguration
	}
	defer root.Close()
	file, err := openFile(root, "index.html")
	if err != nil {
		return ErrConfiguration
	}
	return file.Close()
}

const maxHealthProbeWorkers = 8

func (h *Host) Healthy(a state.Application) bool {
	if a.Stopping {
		return false
	}
	if a.Active != nil && a.Active.Kind == "process" {
		return h.Address != "" && available(a)
	}
	if a.Active != nil && a.Active.APIApp != "" {
		h.routesMu.RLock()
		provider := h.routes["/"+a.Environment+"/"+a.Active.APIApp+"/"]
		h.routesMu.RUnlock()
		if provider.Stopping || !compatibleAPI(provider.Active, a.Active.APIVersion) || !available(provider) {
			return false
		}
	}
	return a.Active != nil && h.Address != "" && h.ready(*a.Active) == nil
}

// HealthyBatch evaluates health for all supplied applications using bounded
// concurrency, deduplicating probes for shared APIApp providers and respecting
// context cancellation without mutating supervision failure counters.
func (h *Host) HealthyBatch(ctx context.Context, apps []state.Application) map[string]bool {
	results := make(map[string]bool, len(apps))
	if len(apps) == 0 {
		return results
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if h.Address == "" {
		for _, a := range apps {
			results[a.Prefix()] = false
		}
		return results
	}

	type probeKey struct {
		prefix  string
		process state.Process
		probe   string
		health  string
	}
	type probeTarget struct {
		key probeKey
		app state.Application
	}
	type appEval struct {
		prefix    string
		app       state.Application
		needsKey  probeKey
		checkFile bool
	}

	var providers map[string]state.Application
	for _, a := range apps {
		if !a.Stopping && a.Active != nil && a.Active.Kind != "process" && a.Active.APIApp != "" {
			if providers == nil {
				providers = make(map[string]state.Application)
			}
			providers["/"+a.Environment+"/"+a.Active.APIApp+"/"] = state.Application{}
		}
	}
	if len(providers) > 0 {
		h.routesMu.RLock()
		for pk := range providers {
			providers[pk] = h.routes[pk]
		}
		h.routesMu.RUnlock()
	}

	var evals []appEval
	seenTargets := make(map[probeKey]struct{})
	var targets []probeTarget
	addTarget := func(t state.Application) probeKey {
		k := probeKey{
			prefix:  t.Prefix(),
			process: t.Process,
			probe:   t.Active.Probe,
			health:  t.Active.Health,
		}
		if _, ok := seenTargets[k]; !ok {
			seenTargets[k] = struct{}{}
			targets = append(targets, probeTarget{key: k, app: t})
		}
		return k
	}

	for _, a := range apps {
		prefix := a.Prefix()
		if a.Stopping || a.Active == nil {
			results[prefix] = false
			continue
		}
		if a.Active.Kind == "process" {
			evals = append(evals, appEval{
				prefix:   prefix,
				app:      a,
				needsKey: addTarget(a),
			})
			continue
		}
		if a.Active.APIApp != "" {
			provider := providers["/"+a.Environment+"/"+a.Active.APIApp+"/"]
			if provider.Stopping || !compatibleAPI(provider.Active, a.Active.APIVersion) {
				results[prefix] = false
				continue
			}
			evals = append(evals, appEval{
				prefix:    prefix,
				app:       a,
				needsKey:  addTarget(provider),
				checkFile: true,
			})
			continue
		}
		results[prefix] = h.ready(*a.Active) == nil
	}

	if len(targets) > 0 {
		probed := make(map[probeKey]bool, len(targets))
		if len(targets) == 1 {
			probed[targets[0].key] = availableCtx(ctx, targets[0].app)
		} else {
			workers := min(maxHealthProbeWorkers, len(targets))
			jobs := make(chan int, len(targets))
			for i := range targets {
				jobs <- i
			}
			close(jobs)

			outcomes := make([]bool, len(targets))
			var wg sync.WaitGroup
			wg.Add(workers)
			for range workers {
				go func() {
					defer wg.Done()
					for i := range jobs {
						if ctx.Err() != nil {
							return
						}
						outcomes[i] = availableCtx(ctx, targets[i].app)
					}
				}()
			}
			wg.Wait()
			for i, t := range targets {
				probed[t.key] = outcomes[i]
			}
		}
		for _, ev := range evals {
			ok := probed[ev.needsKey]
			if ok && ev.checkFile {
				ok = h.ready(*ev.app.Active) == nil
			}
			results[ev.prefix] = ok
		}
	}

	return results
}

// Avoid serving the state directory or an ancestor containing it.
func (h *Host) siteRoot(c state.Config) (*os.Root, error) {
	if c.Release != nil {
		if !filepath.IsLocal(c.Path) || filepath.Base(c.Path) != c.Path || !strings.HasPrefix(c.Path, "release-") {
			return nil, ErrConfiguration
		}
		packages, err := os.OpenRoot(filepath.Join(h.db.DataDir(), "packages"))
		if err != nil {
			return nil, err
		}
		defer packages.Close()
		st, err := packages.Lstat(c.Path)
		if err != nil || !st.IsDir() {
			return nil, ErrConfiguration
		}
		return packages.OpenRoot(c.Path)
	}
	dir, err := h.externalDirectory(c.Path)
	if err != nil {
		return nil, err
	}
	return os.OpenRoot(dir)
}

func (h *Host) externalDirectory(name string) (string, error) {
	if !filepath.IsAbs(name) {
		return "", ErrConfiguration
	}
	dir, err := filepath.EvalSymlinks(name)
	if err != nil {
		return "", err
	}
	stateDir := h.stateDir
	if stateDir == "" {
		stateDir, err = filepath.Abs(h.db.DataDir())
		if err != nil {
			return "", err
		}
		stateDir, err = filepath.EvalSymlinks(stateDir)
		if err != nil {
			return "", err
		}
	}
	for _, pair := range [][2]string{{dir, stateDir}, {stateDir, dir}} {
		rel, err := filepath.Rel(pair[0], pair[1])
		if err == nil && filepath.IsLocal(rel) {
			return "", ErrConfiguration
		}
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return "", ErrConfiguration
	}
	return dir, nil
}
func openFile(root *os.Root, name string) (*os.File, error) {
	if !fs.ValidPath(name) || strings.ContainsAny(name, "\\:") {
		return nil, fs.ErrInvalid
	}
	prefix := ""
	for _, part := range strings.Split(name, "/") {
		if strings.HasPrefix(part, ".") {
			return nil, fs.ErrPermission
		}
		prefix = path.Join(prefix, part)
		st, err := root.Lstat(prefix)
		if err != nil {
			return nil, err
		}
		if st.Mode()&os.ModeSymlink != 0 || (!st.IsDir() && !st.Mode().IsRegular()) {
			return nil, fs.ErrPermission
		}
		if prefix == name && !st.Mode().IsRegular() {
			return nil, fs.ErrInvalid
		}
	}
	return root.Open(name)
}
func (h *Host) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.serveApplication(w, r, "")
}
func (h *Host) serveApplication(w http.ResponseWriter, r *http.Request, fixed string) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if fixed == "" && h.servePublicStatus(w, r) {
		return
	}
	if r.URL.Path == "/neosco-launcher" || strings.HasPrefix(r.URL.Path, "/neosco-launcher/") || strings.ContainsAny(r.URL.Path, "\\\x00") {
		h.Traffic.Pages.Write(w, r, "", "", 404, false)
		return
	}
	for part := range strings.SplitSeq(r.URL.Path, "/") {
		if part == "." || part == ".." {
			h.Traffic.Pages.Write(w, r, "", "", 404, false)
			return
		}
	}
	h.routesMu.RLock()
	var route match
	if fixed == "" {
		route = h.resolve(r)
	} else {
		route = match{id: fixed, prefix: "/", rest: strings.TrimPrefix(r.URL.Path, "/")}
	}
	prefix := route.id
	a, ok := h.routes[prefix]
	if !ok {
		a.Environment = route.environment
	}
	if !ok && prefix != "" {
		a.Environment, a.Key, _ = strings.Cut(strings.Trim(prefix, "/"), "/")
	}
	scheduled, _ := h.scheduled(a.Environment, a.Key, time.Now().Unix())
	paused := h.paused[a.Environment]
	var unavailable bool
	if a.Active != nil && a.Active.APIApp != "" {
		// Derive the public prefix and look up the provider from this exact routing snapshot.
		endpoint, valid := h.linkedEndpoint(a, r, fixed)
		if valid {
			copy := *a.Active
			copy.API = endpoint
			a.Active = &copy
		} else {
			unavailable = true
		}
	}
	if group := h.requests[prefix]; group != nil && ok {
		group.Add(1)
		defer group.Done()
	}
	h.routesMu.RUnlock()
	if route.canonical == "not-found" {
		h.Traffic.Pages.Write(w, r, a.Environment, a.Key, 404, false)
		return
	}
	if route.canonical == "redirect" {
		w.Header().Set("Location", route.location)
		w.WriteHeader(http.StatusPermanentRedirect)
		return
	}
	var measured *measuredWriter
	if prefix != "" {
		var finish func()
		measured, finish = h.metrics.begin(w, prefix)
		defer finish()
		span := h.Telemetry.Start("http.request", a.Environment, a.Key, r.Header)
		if span != nil {
			defer func() {
				status := measured.status
				if status == 0 {
					status = 200
				}
				span.End(status, status >= 400)
			}()
		}
		w = measured
	}
	if !ok && (!scheduled && !paused || a.Key == "") {
		h.Traffic.Pages.Write(w, r, a.Environment, a.Key, 404, false)
		return
	}
	admission := h.Traffic.Admit(w, r, a.Environment, a.Key, route.rest)
	if admission == nil {
		return
	}
	defer admission.Close()
	observeUpstream := false
	if measured != nil {
		defer func() {
			if observeUpstream {
				status := measured.status
				if status == 0 {
					status = http.StatusOK
				}
				admission.ObserveStatus(status)
			}
		}()
	}
	if paused || a.Stopping || a.Maintenance || scheduled && !admission.BypassesWindow(r) {
		h.Traffic.Pages.Write(w, r, a.Environment, a.Key, 503, true)
		return
	}
	if unavailable {
		h.Traffic.Pages.Write(w, r, a.Environment, a.Key, 503, false)
		return
	}
	if a.Active == nil || a.Active.Probe == "process" {
		h.Traffic.Pages.Write(w, r, a.Environment, a.Key, 404, false)
		return
	}
	if route.redirect {
		location := route.prefix
		if r.URL.RawQuery != "" {
			location += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, location, http.StatusPermanentRedirect)
		return
	}
	if a.Active.Kind == "process" {
		observeUpstream = true
		h.proxy(w, r, a, route.prefix, route.rest, admission.ModifyResponse)
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", 405)
		return
	}
	observeUpstream = true
	h.static(w, r, a, fixed, route.prefix, route.rest)
}

var versionedAsset = regexp.MustCompile(`(?i)[.-][a-z0-9_-]{8,64}\.(js|css|woff2|png|svg|webp)$`)

func (h *Host) static(w http.ResponseWriter, r *http.Request, a state.Application, fixed, prefix, name string) {
	var lease *rootLease
	var err error
	for range 5 {
		lease, err = h.acquireSiteRoot(*a.Active)
		if err == nil {
			break
		}
		h.routesMu.RLock()
		cur, ok := h.routes[a.Prefix()]
		paused := h.paused[a.Environment]
		var endpoint string
		validEndpoint := true
		if ok && cur.Active != nil && cur.Active.APIApp != "" {
			endpoint, validEndpoint = h.linkedEndpoint(cur, r, fixed)
		}
		h.routesMu.RUnlock()
		if !ok || cur.Active == nil || cur.Active.Kind != "static" || cur.Active.Path == a.Active.Path {
			break
		}
		if paused || cur.Stopping || cur.Maintenance {
			h.Traffic.Pages.Write(w, r, cur.Environment, cur.Key, 503, true)
			return
		}
		if cur.Active.APIApp != "" {
			if !validEndpoint {
				h.Traffic.Pages.Write(w, r, cur.Environment, cur.Key, 503, false)
				return
			}
			copyCfg := *cur.Active
			copyCfg.API = endpoint
			cur.Active = &copyCfg
		}
		a = cur
	}
	if err != nil {
		h.Traffic.Pages.Write(w, r, a.Environment, a.Key, 503, false)
		return
	}
	defer lease.Release()
	root := lease.Root()
	if name == "runtime-config.json" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "HEAD" {
			json.NewEncoder(w).Encode(map[string]string{"basePath": prefix, "api": a.Active.API})
		}
		return
	}
	if name == "" || strings.HasSuffix(name, "/") {
		if name != "" && a.Active.SPA && strings.Contains(r.Header.Get("Accept"), "text/html") && fs.ValidPath(strings.TrimSuffix(name, "/")) {
			name = "index.html"
		} else {
			name += "index.html"
		}
	}
	var oldLease *rootLease
	defer func() {
		if oldLease != nil {
			oldLease.Release()
		}
	}()
	f, err := openFile(root, name)
	if errors.Is(err, fs.ErrNotExist) && a.Active.Release != nil && versionedAsset.MatchString(name) {
		if releasePath, ok := h.lookupRetainedAsset(a, name); ok {
			oldCfg := state.Config{Kind: "static", Path: releasePath, Release: a.Active.Release}
			if leased, e := h.acquireSiteRoot(oldCfg); e == nil {
				oldLease = leased
				f, err = openFile(oldLease.Root(), name)
			}
		}
	}
	if errors.Is(err, fs.ErrNotExist) && a.Active.SPA && path.Ext(name) == "" && strings.Contains(r.Header.Get("Accept"), "text/html") {
		name = "index.html"
		f, err = openFile(root, name)
	}
	if err != nil {
		h.Traffic.Pages.Write(w, r, a.Environment, a.Key, 404, false)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		h.Traffic.Pages.Write(w, r, a.Environment, a.Key, 404, false)
		return
	}
	if name == "index.html" {
		w.Header().Set("Cache-Control", "no-cache")
		// Bundles can opt into the actual request prefix before the browser
		// resolves relative scripts, even on a direct visit to a nested SPA path.
		const marker = "<!-- neosco-base -->"
		var head [4096]byte
		n, _ := f.ReadAt(head[:], 0)
		if bytes.Contains(head[:n], []byte(marker)) {
			const maxIndex = 2 << 20
			body, err := io.ReadAll(io.LimitReader(f, maxIndex+1))
			if err != nil || len(body) > maxIndex {
				h.Traffic.Pages.Write(w, r, a.Environment, a.Key, 500, false)
				return
			}
			tag := `<base href="` + html.EscapeString(prefix) + `">`
			body = bytes.Replace(body, []byte(marker), []byte(tag), 1)
			// An alias change can change the representation without changing mtime.
			http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
			return
		}
	}
	http.ServeContent(w, r, name, info.ModTime(), f)
}
func validatePublic(c state.Config) error {
	if c.API != "" {
		u, err := url.Parse(c.API)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(c.API, "\\\r\n") || !((u.Scheme == "https" && u.Hostname() != "") || (strings.HasPrefix(c.API, "/") && !strings.HasPrefix(c.API, "//"))) {
			return ErrConfiguration
		}
	}
	return nil
}

func (h *Host) activate(actor string, a state.Application, action string) error {
	h.routesMu.Lock()
	prefix := a.Prefix()
	if action == "start" || action == "stop" {
		delete(h.manualAtBoot, prefix)
	}
	prior := h.requests[prefix]
	prev, hadPrev := h.routes[prefix]
	if a.Active == nil {
		h.failures.Delete(prefix)
		h.failedStarts.Delete(prefix)
		if a.Maintenance {
			h.routes[prefix] = a
		} else {
			delete(h.routes, prefix)
		}
		delete(h.requests, prefix)
	} else {
		h.routes[prefix] = a
		if a.Active.Kind == "process" && (action == "start" || action == "reload") {
			h.requests[prefix] = new(sync.WaitGroup)
		}
	}
	h.routesMu.Unlock()
	h.versionedAssets.invalidate(prefix)
	if hadPrev && prev.Active != nil && prev.Active.Kind == "static" {
		if a.Active == nil || prev.Active.Path != a.Active.Path || (prev.Active.Release != nil) != (a.Active.Release != nil) {
			h.rootCache.evict(rootKey(*prev.Active), false)
		}
	}
	if a.Active != nil && a.Active.Kind == "static" && (action == "reload" || action == "start") {
		h.rootCache.evict(rootKey(*a.Active), false)
	}
	if action == "start" || action == "reload" || action == "stop" || action == "stopping" || action == "delete" {
		if hadPrev && prev.Process.PID > 0 {
			h.liveness.invalidateAdopted(prev.Process)
			if a.Active == nil || prev.Process != a.Process {
				h.liveness.forgetSpawned(prev.Process)
			}
		}
		if a.Process.PID > 0 {
			h.liveness.invalidateAdopted(a.Process)
			if a.Active == nil {
				h.liveness.forgetSpawned(a.Process)
			}
		}
	}
	if action == "reload" && a.Active.Kind == "process" {
		if prior != nil {
			seconds := a.Supervision.DrainSeconds
			if seconds == 0 {
				seconds = 3
			}
			drained := make(chan struct{})
			go func() { prior.Wait(); close(drained) }()
			select {
			case <-drained:
			case <-time.After(time.Duration(seconds) * time.Second):
			}
		}
		if err := h.reconcile(a); err != nil {
			h.db.RecordOutcome(actor, "process.cleanup-pending", a.Environment+"/"+a.Key, state.OutcomeFailure)
			return ErrCleanup
		}
	}

	return nil
}
