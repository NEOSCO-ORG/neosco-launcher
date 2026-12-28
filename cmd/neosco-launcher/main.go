package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/admin"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/alerts"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/capacity"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/launcherlog"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/service"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/traffic"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/update"
	"github.com/NEOSCO-ORG/neosco-launcher/ui"
	"golang.org/x/term"
)

var version = "dev"

// Optional build-time Ed25519 update public key, Base64 encoded. It may also
// be supplied through NEOSCO_UPDATE_PUBLIC_KEY.
var updatePublicKey = ""

func loadUpdateKey() ed25519.PublicKey {
	raw := os.Getenv("NEOSCO_UPDATE_PUBLIC_KEY")
	if raw == "" {
		raw = updatePublicKey
	}
	if raw == "" {
		return nil
	}
	key, err := update.ParsePublicKey(raw)
	if err != nil {
		slog.Error("update.public-key-invalid")
		return nil
	}
	return key
}

func identity() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, v := range info.Settings {
			if v.Key == "vcs.revision" && len(v.Value) >= 12 {
				return version + "+" + v.Value[:12]
			}
		}
	}
	return version
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "capture-output" {
		if hosting.Capture(os.Stdin, os.Args[2]) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "update-helper" {
		flags := flag.NewFlagSet("update-helper", flag.ContinueOnError)
		plan := flags.String("plan", "", "private update plan")
		if flags.Parse(os.Args[2:]) != nil || *plan == "" || flags.NArg() != 0 {
			os.Exit(2)
		}
		if err := update.UpdateHelper(*plan); err != nil {
			fmt.Fprintln(os.Stderr, "update-helper:", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "neosco-launcher:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	command := "serve"
	if len(args) > 0 {
		command = args[0]
		args = args[1:]
	}
	switch command {
	case "service":
		return serviceCommand(ctx, args, out)
	case "stop-all":
		return stopAllCommand(args, out)
	case "desktop-update":
		return desktopUpdateCommand(ctx, args, out)
	}
	switch command {
	case "--version", "version":
		fmt.Fprintln(out, "neosco-launcher", identity())
		return nil
	case "help", "--help", "-h":
		fmt.Fprintln(out, "Usage: neosco-launcher [serve|setup-code|login-url|rotate-key|reset-override --scope SCOPE --field FIELD|reset-admin-allowlist|recover --username NAME|backup [--raw] --file FILE|restore --file FILE|stop-all|desktop-update check|download|service install|uninstall|status|start|stop|restart|run] [--data-dir DIRECTORY] | version")
		return nil
	case "serve", "setup-code", "login-url", "rotate-key", "reset-override", "reset-admin-allowlist", "recover", "backup", "restore":
	default:
		return errors.New("unknown command, see --help")
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	var username, file, scope, field string
	var raw bool
	if command == "reset-override" {
		flags.StringVar(&scope, "scope", "", "traffic scope (*, environment or environment/application)")
		flags.StringVar(&field, "field", "", "exact traffic policy field name")
	}
	if command == "backup" {
		flags.BoolVar(&raw, "raw", false, "export a private SQLite snapshot without the master key or bundle encryption")
	}
	if command == "backup" || command == "restore" {
		flags.StringVar(&file, "file", "", "encrypted recovery bundle")
	}
	if command == "recover" {
		flags.StringVar(&username, "username", "", "global administrator to recover")
	}
	dir := flags.String("data-dir", os.Getenv("NEOSCO_DATA_DIR"), "private launcher data directory")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments, see --help")
	}
	resolvedDir, err := dataDirDefault(*dir)
	if err != nil {
		return err
	}
	*dir = resolvedDir
	if command == "backup" || command == "restore" {
		return bundle(command, *dir, file, raw, out)
	}
	if command == "reset-admin-allowlist" {
		return resetAdminAllowlist(ctx, *dir, out)
	}
	if command == "rotate-key" || command == "recover" || command == "reset-override" {
		if _, err := os.Stat(filepath.Join(*dir, "state.db")); err != nil {
			return errors.New("choose an existing data directory")
		}
		db, err := state.Open(*dir, "")
		if err != nil {
			return err
		}
		defer db.Close()
		if command == "reset-override" {
			return resetOverride(db, scope, field)
		}
		if command == "recover" {
			if username == "" || !term.IsTerminal(int(os.Stdin.Fd())) {
				return errors.New("use --username and an interactive terminal")
			}
			fmt.Fprint(out, "New password (also removes two-step sign-in) ")
			first, e := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(out)
			if e != nil {
				return e
			}
			fmt.Fprint(out, "Confirm new password ")
			second, e := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(out)
			if e != nil || !bytes.Equal(first, second) {
				return errors.New("passwords do not match")
			}
			return admin.Recover(db, username, string(first))
		}
		if db.ExternalKey() {
			return errors.New("an external master key is configured")
		}
		return db.RotateKey("local-console")
	}
	path := filepath.Join(*dir, "runtime.json")
	if command == "login-url" {
		return printLoginURL(path, out)
	}
	if command == "setup-code" {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("start the launcher with this data directory first: %w", err)
		}
		var rt discovery
		if err = json.Unmarshal(data, &rt); err != nil {
			return errors.New("invalid runtime file")
		}
		if rt.SetupCode == "" {
			return errors.New("administrator setup is already complete")
		}
		fmt.Fprintln(out, rt.SetupCode)
		return nil
	}
	return serve(ctx, *dir, path, out)
}

type discovery struct {
	URL            string `json:"url"`
	SetupCode      string `json:"setupCode,omitempty"`
	LocalToken     string `json:"localToken,omitempty"`
	Version        string `json:"version,omitempty"`
	ServiceManager string `json:"serviceManager,omitempty"`
	Owner          string `json:"owner,omitempty"`
	PID            int    `json:"pid,omitempty"`
	PublicAddress  string `json:"publicAddress,omitempty"`
}

func (rt discovery) publish(path string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".runtime-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(rt)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(f.Name(), path)
}

func listen(plan state.PortPlan, preferred int, bind func(string, string) (net.Listener, error)) (net.Listener, error) {
	for i := 0; i < plan.Size; i++ {
		port := plan.First + (preferred-plan.First+i)%plan.Size
		l, err := bind("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			return l, nil
		}
		if !addressInUse(err) {
			return nil, err
		}
	}
	return nil, errors.New("no free loopback management ports in block zero")
}

func serve(ctx context.Context, dir, path string, out io.Writer) error {
	if _, err := capacity.Read(); err != nil {
		return err
	}
	closeLogs, err := launcherlog.Open(dir, "info")
	if err != nil {
		return err
	}
	defer closeLogs()
	runCtx, stopRun := context.WithCancel(ctx)
	defer stopRun()
	slog.Info("launcher.starting", "version", identity())
	db, err := state.Open(dir, os.Getenv("NEOSCO_ADMIN_PORT"))
	if err != nil {
		slog.Error("launcher.startup-failed", "stage", "state", "error", err.Error())
		return err
	}
	defer db.Close()
	if level, err := db.LogLevel(); err == nil {
		_ = launcherlog.SetLevel(level)
	}
	preferred, err := db.Port()
	if err != nil {
		return err
	}
	l, err := listen(db.Ports(), preferred, net.Listen)
	if err != nil {
		slog.Error("launcher.startup-failed", "stage", "admin-listener", "error", err.Error())
		return err
	}
	defer l.Close()
	addr := l.Addr().String()
	rt := discovery{URL: "http://" + addr + admin.Base, LocalToken: rand.Text() + rand.Text()}
	account, err := db.Admin()
	if err != nil {
		return err
	}
	if account == nil {
		rt.SetupCode = rand.Text()
	}
	onClaim := func() {
		rt.SetupCode = ""
		if err := rt.publish(path); err != nil {
			os.Remove(path)
			slog.Error("runtime.discovery-failed", "error", err.Error())
		}
	}
	handler, err := admin.New(db, addr, identity(), rt.SetupCode, onClaim, ui.Assets())
	if err != nil {
		return err
	}
	defer handler.CloseEvents()
	receiver, err := alerts.OpenTelegram(db.Ports())
	if err != nil {
		return err
	}
	defer receiver.Close()
	handler.WithTelegram(receiver)
	handler.WithLocalToken(rt.LocalToken)
	exe, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	rt.Version = identity()
	rt.ServiceManager = service.DetectManager()
	rt.Owner = update.ManagedOwner(exe)
	rt.PID = os.Getpid()
	handler.WithUpdates(loadUpdateKey(), exe, stopRun)
	handler.WithService(service.DetectManager(), exe, dir)
	host, err := hosting.New(db, "")
	if err != nil {
		return err
	}
	countrySources, err := traffic.ParseCountrySources(os.Getenv("NEOSCO_COUNTRY_DATA_URLS"))
	if err != nil {
		return err
	}
	if err = host.Traffic.ConfigureCountrySources(countrySources, nil); err != nil {
		return err
	}
	botSources, err := traffic.ParseBotSources(os.Getenv("NEOSCO_BOT_DATA_URLS"))
	if err != nil {
		return err
	}
	if err = host.Traffic.ConfigureBotSources(botSources, nil); err != nil {
		return err
	}
	wafBundleURL, err := traffic.ParseWAFBundleURL(os.Getenv("NEOSCO_WAF_BUNDLE_URL"))
	if err != nil {
		return err
	}
	wafPublicKeys, err := traffic.ParseWAFPublicKeys(os.Getenv("NEOSCO_WAF_PUBLIC_KEYS"))
	if err != nil {
		return err
	}
	if err = host.Traffic.ConfigureWAFBundle(wafBundleURL, wafPublicKeys, nil); err != nil {
		return err
	}
	stopPublic := startPublic(runCtx, dir, host)
	defer stopPublic()
	rt.PublicAddress = host.Address
	host.RestorePorts()
	defer host.ClosePorts()
	handler.WithHost(host)
	stopRelay := startRelay(runCtx, dir, handler, db.Ports())
	defer stopRelay()
	jobs, cancelJobs := context.WithCancel(runCtx)
	jobsDone := make(chan struct{})
	supervisionDone := make(chan struct{})
	go func() { defer close(supervisionDone); host.RunSupervision(jobs) }()
	windowsDone := make(chan struct{})
	go func() { defer close(windowsDone); host.RunWindows(jobs) }()
	telemetryDone := make(chan struct{})
	go func() { defer close(telemetryDone); handler.RunTelemetry(jobs) }()
	alertsDone := make(chan struct{})
	go func() { defer close(alertsDone); handler.RunAlerts(jobs) }()
	updatesDone := make(chan struct{})
	go func() { defer close(updatesDone); handler.RunUpdates(jobs) }()
	countriesDone := make(chan struct{})
	go func() { defer close(countriesDone); host.Traffic.RunCountryRefresh(jobs) }()
	botsDone := make(chan struct{})
	go func() { defer close(botsDone); host.Traffic.RunBotRefresh(jobs) }()
	wafBundleDone := make(chan struct{})
	go func() { defer close(wafBundleDone); host.Traffic.RunWAFRefresh(jobs) }()
	startupDone := make(chan struct{})
	go func() { defer close(startupDone); host.ReconcileStartup(jobs) }()
	go func() { defer close(jobsDone); handler.RunSchedules(jobs) }()
	defer func() {
		cancelJobs()
		<-jobsDone
		<-alertsDone
		<-windowsDone
		<-supervisionDone
		<-telemetryDone
		<-updatesDone
		<-countriesDone
		<-botsDone
		<-wafBundleDone
		<-startupDone
	}()
	if err = rt.publish(path); err != nil {
		return err
	}
	defer os.Remove(path)
	fmt.Fprintln(out, "Neosco Launcher", identity(), rt.URL)
	slog.Info("launcher.ready", "version", identity(), "address", addr, "url", rt.URL)
	srv := http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	// Shutdown normally waits for unclaimed connections until the header
	// timeout. Discard browser preconnections without interrupting handlers.
	var waiting sync.Map
	srv.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateNew {
			waiting.Store(c, struct{}{})
		} else {
			waiting.Delete(c)
		}
	}
	srv.RegisterOnShutdown(func() {
		waiting.Range(func(key, _ any) bool {
			if _, ok := waiting.LoadAndDelete(key); ok {
				key.(net.Conn).Close()
			}
			return true
		})
	})
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	select {
	case err := <-done:
		return err
	case <-runCtx.Done():
		slog.Info("launcher.stopping")
		handler.CloseEvents()
		deadline, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(deadline); err != nil {
			srv.Close()
			return err
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func printLoginURL(path string, out io.Writer) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("start the launcher with this data directory first: %w", err)
	}
	var rt discovery
	if err = json.Unmarshal(data, &rt); err != nil || rt.LocalToken == "" {
		return errors.New("invalid runtime file")
	}
	req, err := http.NewRequest("POST", rt.URL+"api/v1/login-link", strings.NewReader("{}"))
	if err != nil {
		return err
	}
	req.Header.Set("Origin", "http://"+req.URL.Host)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Neosco-Local-Token", rt.LocalToken)
	client := http.Client{Timeout: 5 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("cannot reach the running launcher")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("launcher rejected the local credential (status %d)", res.StatusCode)
	}
	var result struct{ URL string }
	if err = json.NewDecoder(res.Body).Decode(&result); err != nil || result.URL == "" {
		return errors.New("invalid launcher response")
	}
	fmt.Fprintln(out, result.URL)
	return nil
}
