package hosting

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/shirou/gopsutil/v4/process"
)

const (
	proxyMaxIdleConnsPerHost = 64
	proxyMaxIdleConns        = 512
	proxyCopyBufferSize      = 32 * 1024
)

type proxyBufferPool struct {
	pool sync.Pool
}

var _ httputil.BufferPool = (*proxyBufferPool)(nil)

func newProxyBufferPool() *proxyBufferPool {
	return &proxyBufferPool{
		pool: sync.Pool{
			New: func() any {
				buf := make([]byte, proxyCopyBufferSize)
				return &buf
			},
		},
	}
}

func (p *proxyBufferPool) Get() []byte {
	if v := p.pool.Get(); v != nil {
		return (*v.(*[]byte))[:proxyCopyBufferSize]
	}
	return make([]byte, proxyCopyBufferSize)
}

func (p *proxyBufferPool) Put(buf []byte) {
	if cap(buf) < proxyCopyBufferSize {
		return
	}
	buf = buf[:proxyCopyBufferSize]
	p.pool.Put(&buf)
}

var ErrCleanup = errors.New("new process is active but the previous instance still needs inspection")
var ErrStart = errors.New("could not start the process")
var ErrIdentity = errors.New("cannot verify process identity")
var transport = &http.Transport{
	DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
	MaxIdleConns:          proxyMaxIdleConns,
	MaxIdleConnsPerHost:   proxyMaxIdleConnsPerHost,
	ResponseHeaderTimeout: 30 * time.Second,
	IdleConnTimeout:       30 * time.Second,
	DisableCompression:    true,
}
var proxyBuffers = newProxyBufferPool()
var probe = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 500 * time.Millisecond, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}

var identifyHook atomic.Pointer[func(int) (state.Process, error)]

func target(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }
func identify(pid int) (state.Process, error) {
	if hook := identifyHook.Load(); hook != nil {
		return (*hook)(pid)
	}
	return identifyOS(pid)
}
func identifyOS(pid int) (state.Process, error) {
	p, err := process.NewProcess(int32(pid))
	if err != nil {
		return state.Process{}, err
	}
	start, err := p.CreateTime()
	if err != nil || start <= 0 {
		return state.Process{}, ErrIdentity
	}
	exe, err := p.Exe()
	if err != nil || exe == "" {
		return state.Process{}, ErrIdentity
	}
	return state.Process{PID: pid, Started: start, Executable: exe}, nil
}
func alive(p state.Process) bool {
	if p.PID <= 0 {
		return false
	}
	got, err := identify(p.PID)
	got.Port = p.Port
	got.Job = p.Job
	return err == nil && p == got
}
func available(a state.Application) bool {
	return availableCtx(context.Background(), a)
}
func availableCtx(ctx context.Context, a state.Application) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil || a.Active == nil || !alive(a.Process) {
		return false
	}
	switch a.Active.Probe {
	case "process":
		return true
	case "tcp":
		d := net.Dialer{Timeout: 500 * time.Millisecond}
		conn, err := d.DialContext(ctx, "tcp4", target(a.Process.Port))
		if err != nil {
			return false
		}
		conn.Close()
		return true
	case "", "http":
	default:
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+target(a.Process.Port)+a.Active.Health, nil)
	if err != nil {
		return false
	}
	r, err := probe.Do(req)
	if err != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode >= 200 && r.StatusCode < 300
}

func checkProcess(c state.Config) error {
	if c.Kind != "process" || !filepath.IsAbs(c.Path) || len(c.Args) > 128 || c.API != "" || c.SPA {
		return ErrConfiguration
	}
	info, err := os.Stat(c.Path)
	if err != nil || !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode()&0111 == 0 {
		return ErrConfiguration
	}
	if !c.LogPolicy().Valid() || !state.ValidProbe(c.Probe, c.Health) {
		return ErrConfiguration
	}
	for _, arg := range c.Args {
		if strings.ContainsRune(arg, 0) {
			return ErrConfiguration
		}
	}
	return nil
}
func (h *Host) checkLaunch(c state.Config) error {
	if err := checkProcess(c); err != nil {
		return err
	}
	for _, dir := range []string{c.WorkingDir, c.DataDir} {
		if dir != "" {
			if _, err := h.externalDirectory(dir); err != nil {
				return ErrDirectory
			}
		}
	}
	if c.DataDir == "" && strings.Contains(strings.Join(c.Args, " "), "{data}") {
		return ErrDirectory
	}
	return nil
}

var ErrDirectory = errors.New("choose existing absolute directories outside launcher storage and supply a data directory for {data}")

func (h *Host) arguments(a state.Application, port, releaseDir string) []string {
	base := "/" + h.Route(a.Environment, "").Alias + "/" + h.Route(a.Environment, a.Key).Alias + "/"
	replace := strings.NewReplacer("{port}", port, "{release}", releaseDir, "{environment}", a.Environment, "{app}", a.Key, "{data}", a.Desired.DataDir, "{basePath}", base)
	args := make([]string, len(a.Desired.Args))
	for i, arg := range a.Desired.Args {
		args[i] = replace.Replace(arg)
	}
	return args
}

func (h *Host) logPath(a state.Application) string {
	key := a.Key
	slot := a.LastLogSlot
	if a.Process.Port != 0 {
		slot = a.Process.Port
		if slot == a.Port {
			slot = 0
		}
	}
	if slot != 0 {
		key += "." + strconv.Itoa(slot)
	}
	return filepath.Join(h.db.DataDir(), "logs", a.Environment, key+".log")
}
func (h *Host) Logs(env, key string) (string, error) {
	apps, err := h.db.Applications(env)
	if err != nil {
		return "", err
	}
	for _, a := range apps {
		if a.Key == key && a.Desired.Kind == "process" {
			f, err := os.Open(h.logPath(a))
			if errors.Is(err, os.ErrNotExist) {
				return "", nil
			}
			if err != nil {
				return "", err
			}
			defer f.Close()
			st, err := f.Stat()
			if err != nil {
				return "", err
			}
			const limit = 64 << 10
			data, err := io.ReadAll(io.NewSectionReader(f, max(0, st.Size()-limit), limit))
			return string(data), err
		}
	}
	return "", state.ErrMissing
}
func (h *Host) start(actor string, a *state.Application, pub *state.Publication, recheck func() error) error {
	return h.launchCtx(context.Background(), actor, a, pub, recheck, false)
}
func (h *Host) launch(actor string, a *state.Application, pub *state.Publication, recheck func() error, recovering bool) error {
	return h.launchCtx(context.Background(), actor, a, pub, recheck, recovering)
}
func (h *Host) launchCtx(ctx context.Context, actor string, a *state.Application, pub *state.Publication, recheck func() error, recovering bool) (result error) {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	key := a.Prefix()
	initial := a.Active == nil
	h.starting.Store(key, true)
	defer func() {
		if result != nil && initial {
			h.failedStarts.Store(key, true)
		} else {
			h.failedStarts.Delete(key)
		}
		h.starting.Delete(key)
	}()
	if err := h.checkLaunch(a.Desired); err != nil {
		return err
	}
	old := a.Process
	if err := h.reconcile(*a); err != nil {
		return err
	}
	portNumber := a.Port
	var reservedPort int
	releasePort := func() {
		if reservedPort != 0 {
			h.portsMu.Lock()
			delete(h.reservedPorts, reservedPort)
			h.portsMu.Unlock()
			reservedPort = 0
		}
	}
	defer releasePort()
	if recovering {
		portNumber = old.Port
	} else if old.Port == a.Port {
		h.portsMu.Lock()
		ports, err := h.db.FreePorts(a.Environment)
		if err != nil {
			h.portsMu.Unlock()
			return err
		}
		portNumber = 0
		for _, port := range ports {
			if h.reservedPorts[port] {
				continue
			}
			test, err := net.Listen("tcp4", target(port))
			if err == nil {
				test.Close()
				portNumber = port
				h.reservedPorts[port] = true
				reservedPort = port
				break
			}
		}
		h.portsMu.Unlock()
		if portNumber == 0 {
			return state.ErrNoPorts
		}
	}
	a.Process = state.Process{Port: portNumber}
	// A terminated process can lose its executable identity before its
	// listening socket closes. Never launch into an occupied address.
	var err error
	for attempt := 0; ; attempt++ {
		listener, bindErr := net.Listen("tcp4", target(a.Process.Port))
		if bindErr == nil {
			listener.Close()
			break
		}
		if attempt == 20 {
			return ErrStart
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	log := h.logPath(*a)
	if err = os.MkdirAll(filepath.Dir(log), 0700); err != nil {
		return err
	}
	secrets, err := h.db.ProcessSecrets(*a)
	if err != nil {
		return err
	}
	values := make([]string, 0, len(secrets))
	for _, value := range secrets {
		values = append(values, value)
	}
	otelVars, otelSecret := h.Telemetry.ProcessEnv(a.Environment, a.Key)
	if otelSecret != "" {
		values = append(values, otelSecret)
	}
	files, err := h.db.FileVariables(a.Environment, a.Key)
	if err != nil {
		return err
	}
	dir, err := h.materialize(a.Process.Port, files, secrets)
	if err != nil {
		return err
	}
	launched := false
	defer func() {
		if dir != "" && !launched {
			os.RemoveAll(dir)
		}
	}()
	f, err := h.logPipe(log, values, a.Desired.LogPolicy())
	if err != nil {
		return err
	}
	defer f.Close()
	port := strconv.Itoa(a.Process.Port)
	releaseDir := ""
	if a.Desired.Package != "" {
		if filepath.Base(a.Desired.Package) != a.Desired.Package || !strings.HasPrefix(a.Desired.Package, "release-") {
			return ErrConfiguration
		}
		releaseDir, err = filepath.Abs(filepath.Join(h.db.DataDir(), "packages", a.Desired.Package))
		if err != nil {
			return err
		}
	} else if strings.Contains(strings.Join(a.Desired.Args, " "), "{release}") {
		return ErrApproval
	}
	args := h.arguments(*a, port, releaseDir)
	cmd := exec.Command(a.Desired.Path, args...)
	cmd.Dir = filepath.Dir(a.Desired.Path)
	if releaseDir != "" {
		cmd.Dir = releaseDir
	}
	if a.Desired.WorkingDir != "" {
		cmd.Dir = a.Desired.WorkingDir
	}
	cmd.Stdout, cmd.Stderr = f, f
	cmd.Env = []string{"PORT=" + port, "HOST=127.0.0.1"}
	for _, name := range []string{"PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG"} {
		if value, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	for _, entry := range otelVars {
		name, _, _ := strings.Cut(entry, "=")
		if _, overridden := secrets[name]; !overridden {
			if _, configured := a.Desired.Variables[name]; configured {
				continue
			}
			cmd.Env = append(cmd.Env, entry)
		}
	}
	// Explicit secret delivery always takes precedence over ordinary values.
	for name, value := range a.Desired.Variables {
		if _, secret := secrets[name]; !secret {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	for name, value := range secrets {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	a.AppliedRevision = a.SecretRevision
	detach(cmd)
	// Record intent before spawning. An interrupted start remains unavailable
	// until inspected, never retried automatically.
	a.Active = &a.Desired
	if err = h.db.StageProcess(actor, *a, "starting"); err != nil {
		return err
	}
	failed := true
	var tracked state.Process
	defer func() {
		if failed {
			if tracked.PID > 0 {
				h.liveness.forgetSpawned(tracked)
			}
			a.Active = nil
			a.Process = state.Process{}
			h.db.ClearPending(actor, *a, "failed")
		}
	}()
	job, err := startGroup(cmd)
	if err != nil {
		return ErrStart
	}
	live := new(atomic.Bool)
	live.Store(true)
	done := make(chan struct{})
	launched = true
	go func() {
		cmd.Wait()
		live.Store(false)
		if dir != "" {
			os.RemoveAll(dir)
		}
		close(done)
	}()
	a.Process, err = identify(cmd.Process.Pid)
	a.Process.Port = portNumber
	a.Process.Job = job
	if err != nil {
		_ = stopLaunched(cmd.Process.Pid, job)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		return ErrStart
	}
	tracked = a.Process
	h.liveness.trackSpawned(tracked, live)
	if err = h.db.StageProcess(actor, *a, "spawn"); err != nil {
		_ = stopLaunched(cmd.Process.Pid, job)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		return err
	}
	releasePort()
	// A worker has no listening socket to signal startup. Reject fast exits
	// before replacing an existing worker or marking this one active.
	if a.Active.Probe == "process" {
		select {
		case <-done:
			return ErrStart
		case <-ctx.Done():
			stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if h.retireCtx(stopCtx, a.Process, a.Supervision) != nil {
				failed = false
			}
			cancel()
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	deadline := time.Now().Add(time.Duration(a.Supervision.StartupSeconds()) * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if h.retireCtx(stopCtx, a.Process, a.Supervision) != nil {
				failed = false
			}
			cancel()
			return ctx.Err()
		}
		if available(*a) {
			if recheck != nil {
				err = recheck()
				if err == nil && !available(*a) {
					err = ErrStart
				}
			}
			if err == nil {
				h.apiLinkMu.Lock()
				var apps []state.Application
				apps, err = h.db.Applications(a.Environment)
				if err == nil {
					err = checkAPILinks(*a, apps)
				}
				if err == nil {
					err = h.db.SwitchProcess(actor, *a, old, pub, recovering)
				}
				h.apiLinkMu.Unlock()
			}
			if err != nil {
				if h.retire(a.Process, a.Supervision) != nil {
					failed = false
				}
				return err
			}
			failed = false
			return nil
		}
		select {
		case <-done:
			return ErrStart
		case <-ctx.Done():
			stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if h.retireCtx(stopCtx, a.Process, a.Supervision) != nil {
				failed = false
			}
			cancel()
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err = h.retire(a.Process, a.Supervision); err != nil {
		failed = false
		return err
	}
	return ErrStart
}

func terminate(p state.Process) error {
	return terminateWith(p, state.Supervision{})
}

func terminateWith(p state.Process, policy state.Supervision) error {
	return terminateWithCtx(context.Background(), p, policy)
}

func terminateWithCtx(ctx context.Context, p state.Process, policy state.Supervision) error {
	if p.PID <= 1 {
		return ErrIdentity
	}
	wait := policy.StopSeconds
	if wait == 0 {
		wait = 3
	}
	if wait < 1 || wait > 120 {
		return ErrConfiguration
	}
	// A verified leader may disappear before its group exits. Do not signal
	// a reused PID or clear protected files while descendants still exist.
	gone := func() bool {
		exists, err := process.PidExists(int32(p.PID))
		return err == nil && !exists && (runtime.GOOS == "windows" && p.Job == "" || groupGone(p))
	}
	if gone() {
		return nil
	}
	signaled := false
	if !alive(p) {
		exists, err := process.PidExists(int32(p.PID))
		if err != nil || exists {
			return ErrIdentity
		}
		if err := stopOrphanGroup(p, false); err != nil {
			return err
		}
		signaled = true
	} else {
		if err := stopGroup(p, false, policy.StopSignal); err != nil {
			return err
		}
		signaled = true
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	forced := false
	for {
		if gone() {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Before(deadline) {
			if forced {
				return ErrAction
			}
			if !alive(p) {
				if gone() {
					return nil
				}
				exists, err := process.PidExists(int32(p.PID))
				if err != nil || exists {
					return ErrIdentity
				}
				if err := stopOrphanGroup(p, signaled); err != nil {
					return err
				}
			} else {
				if err := stopGroup(p, true, policy.StopSignal); err != nil {
					return err
				}
			}
			forced = true
			deadline = time.Now().Add(2 * time.Second)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (h *Host) proxy(w http.ResponseWriter, r *http.Request, a state.Application, prefix, rest string, modify func(*http.Response) error) {
	// Keep the full application configuration out of the proxy callbacks.
	env, key, proc := a.Environment, a.Key, a.Process
	if !h.liveness.alive(proc) {
		h.Traffic.Pages.Write(w, r, env, key, 503, false)
		return
	}
	forward := &httputil.ReverseProxy{Transport: transport, BufferPool: proxyBuffers, ModifyResponse: func(res *http.Response) error {
		h.Traffic.Pages.Intercept(r, res, env, key)
		// Preserve the quota used for admission if an upstream sets its own.
		if w.Header().Get("RateLimit-Limit") != "" {
			for _, name := range []string{"RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset"} {
				res.Header.Del(name)
			}
		}
		return modify(res)
	}, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.Out.URL.Path = "/" + rest
		pr.Out.URL.RawPath = ""
		pr.SetURL(&url.URL{Scheme: "http", Host: target(proc.Port)})
		pr.SetXForwarded()
		pr.Out.Header.Set("X-Forwarded-Prefix", strings.TrimSuffix(prefix, "/"))
		if measured, ok := w.(*measuredWriter); ok {
			pr.Out = measured.route.traceUpstream(pr.Out)
		}
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			h.Traffic.Pages.Write(w, r, env, key, http.StatusRequestEntityTooLarge, false)
			return
		}
		h.liveness.invalidateAdopted(proc)
		if !alive(proc) {
			h.Traffic.Pages.Write(w, r, env, key, 503, false)
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			h.Traffic.Pages.Write(w, r, env, key, 504, false)
			return
		}
		h.Traffic.Pages.Write(w, r, env, key, 502, false)
	}}
	forward.ServeHTTP(w, r)
}

func (h *Host) SetSecret(actor, env, app, name, value string, clear bool, file *bool) error {
	unlock, ok := h.locks.tryLockApp(env, app)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	return h.db.SaveSecret(actor, env, app, name, value, clear, file)
}

func (h *Host) reconcile(a state.Application) error {
	p, err := h.db.Pending(a.Environment, a.Key)
	if err != nil || p.Port == 0 {
		return err
	}
	if p.PID <= 0 {
		return ErrIdentity
	}
	if err = h.retire(p, a.Supervision); err != nil {
		return err
	}
	return h.db.ClearPending("launcher", a, "retire")
}

func (h *Host) SaveShared(actor string, c state.SharedChange) error {
	return h.db.SaveShared(actor, c)
}
func (h *Host) GrantShared(actor, env, app, name string, clear bool) error {
	unlock, ok := h.locks.tryLockApp(env, app)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	return h.db.GrantShared(actor, env, app, name, clear)
}

func (h *Host) SetExecutable(actor, env, key, path string) error {
	unlock, ok := h.locks.tryLockApp(env, key)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	if err := checkProcess(state.Config{Kind: "process", Path: path, Health: "/"}); err != nil {
		return err
	}
	return h.db.SetExecutable(actor, env, key, path)
}

func (h *Host) SetLogging(actor, env, key string, p state.LogPolicy) error {
	unlock, ok := h.locks.tryLockApp(env, key)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	return h.db.SetLogging(actor, env, key, p)
}
