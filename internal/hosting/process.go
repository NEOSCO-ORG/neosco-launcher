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
	"strconv"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/shirou/gopsutil/v4/process"
)

var ErrStart = errors.New("could not start the process")
var ErrIdentity = errors.New("cannot verify process identity")
var transport = &http.Transport{DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 30 * time.Second, DisableCompression: true}
var probe = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 500 * time.Millisecond, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}

func target(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }
func identify(pid int) (state.Process, error) {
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
	return err == nil && p == got
}
func available(a state.Application) bool {
	if !alive(a.Process) {
		return false
	}
	r, err := probe.Get("http://" + target(a.Port) + a.Active.Health)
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
	if err != nil || !info.Mode().IsRegular() {
		return ErrConfiguration
	}
	if !strings.HasPrefix(c.Health, "/") || strings.HasPrefix(c.Health, "//") || strings.ContainsAny(c.Health, "\\?#\r\n ") {
		return ErrConfiguration
	}
	for _, arg := range c.Args {
		if strings.ContainsRune(arg, 0) {
			return ErrConfiguration
		}
	}
	return nil
}
func (h *Host) logPath(a state.Application) string {
	return filepath.Join(h.db.DataDir(), "logs", a.Environment, a.Key+".log")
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
func (h *Host) start(actor string, a *state.Application) error {
	if err := checkProcess(a.Desired); err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", target(a.Port))
	if err != nil {
		return ErrStart
	}
	listener.Close()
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
	f, err := logPipe(log, values)
	if err != nil {
		return err
	}
	defer f.Close()
	port := strconv.Itoa(a.Port)
	args := make([]string, len(a.Desired.Args))
	for i, arg := range a.Desired.Args {
		args[i] = strings.ReplaceAll(arg, "{port}", port)
	}
	cmd := exec.Command(a.Desired.Path, args...)
	cmd.Dir = filepath.Dir(a.Desired.Path)
	cmd.Stdout, cmd.Stderr = f, f
	cmd.Env = []string{"PORT=" + port, "HOST=127.0.0.1"}
	for _, name := range []string{"PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG"} {
		if value, ok := os.LookupEnv(name); ok {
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
	if err = h.db.Transition(actor, *a, "starting"); err != nil {
		return err
	}
	failed := true
	defer func() {
		if failed {
			a.Active = nil
			a.Process = state.Process{}
			h.db.Transition(actor, *a, "failed")
		}
	}()
	if err = cmd.Start(); err != nil {
		return ErrStart
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	a.Process, err = identify(cmd.Process.Pid)
	if err != nil {
		cmd.Process.Kill()
		return ErrStart
	}
	if err = h.db.Transition(actor, *a, "spawn"); err != nil {
		cmd.Process.Kill()
		return err
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if available(*a) {
			if err = h.db.Transition(actor, *a, "start"); err != nil {
				terminate(a.Process)
				return err
			}
			failed = false
			return nil
		}
		select {
		case <-done:
			return ErrStart
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err = terminate(a.Process); err != nil {
		failed = false
		return err
	}
	return ErrStart
}

func terminate(p state.Process) error {
	if p.PID <= 0 {
		return ErrIdentity
	}
	exists, err := process.PidExists(int32(p.PID))
	if err == nil && !exists {
		return nil
	}
	if !alive(p) {
		return ErrIdentity
	}
	if err = stopGroup(p.PID, false); err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		if !alive(p) {
			return nil
		}
		if i == 29 {
			if err = stopGroup(p.PID, true); err != nil {
				return err
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return ErrAction
}
func proxy(w http.ResponseWriter, r *http.Request, a state.Application, rest string) {
	if !alive(a.Process) {
		http.Error(w, "Application unavailable", 503)
		return
	}
	upstream := &url.URL{Scheme: "http", Host: target(a.Port)}
	forward := &httputil.ReverseProxy{Transport: transport, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.Out.URL.Path = "/" + rest
		pr.Out.URL.RawPath = ""
		pr.SetURL(upstream)
		pr.SetXForwarded()
		pr.Out.Header.Set("X-Forwarded-Prefix", strings.TrimSuffix(a.Prefix(), "/"))
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		if errors.Is(err, context.DeadlineExceeded) {
			http.Error(w, "Upstream timeout", 504)
			return
		}
		http.Error(w, "Upstream unavailable", 502)
	}}
	forward.ServeHTTP(w, r)
}

func (h *Host) SetSecret(actor, env, app, name, value string, clear bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.db.SetSecret(actor, env, app, name, value, clear)
}
