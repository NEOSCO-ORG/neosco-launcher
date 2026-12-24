package main

import (
	"context"
	"errors"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"golang.org/x/net/netutil"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
)

// Automatic allocation can overlap a custom range, including on fallback.
func listenOutside(plan state.PortPlan, addr string) (net.Listener, error) {
	network := "tcp4"
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			network = "tcp6"
		}
	}
	for range 32 {
		l, err := net.Listen(network, addr)
		if err != nil {
			return nil, err
		}
		if !plan.Reserved(l.Addr().(*net.TCPAddr).Port) {
			return l, nil
		}
		l.Close()
	}
	return nil, errors.New("no automatic listener port available outside the launcher port range")
}

func publicListener(plan state.PortPlan, value string, fallback bool) (net.Listener, error) {
	port, err := strconv.Atoi(value)
	if err != nil || port < 0 || port > 65535 || plan.Reserved(port) {
		return nil, errors.New("choose a public port outside the launcher port range")
	}
	l, err := listenOutside(plan, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil && fallback && addressInUse(err) {
		l, err = listenOutside(plan, "127.0.0.1:0")
		if err == nil {
			slog.Warn("public.port-fallback", "address", l.Addr().String())
		}
	}
	return l, err
}

func runListener(l net.Listener, handler http.Handler, cert *hosting.Certificate) func() {
	l = netutil.LimitListener(l, 512)
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
	if cert != nil {
		server.TLSConfig = cert.Config()
	}
	go func() {
		var err error
		if cert == nil {
			err = server.Serve(l)
		} else {
			err = server.ServeTLS(l, "", "")
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("public.listener-stopped", "error", err.Error())
		}
	}()
	return func() {
		deadline, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(deadline) != nil {
			server.Close()
		}
	}
}

func startPublic(ctx context.Context, dir string, h *hosting.Host) func() {
	ctx, cancel := context.WithCancel(ctx)
	switch os.Getenv("NEOSCO_PUBLIC_TLS") {
	case "", "off":
	case "acme":
		cert, err := hosting.AutomaticCertificate(filepath.Join(dir, "acme"), os.Getenv("NEOSCO_ACME_HOSTS"), os.Getenv("NEOSCO_ACME_DIRECTORY"), os.Getenv("NEOSCO_ACME_EMAIL"), os.Getenv("NEOSCO_ACME_ACCEPT_TERMS"))
		if err != nil {
			slog.Error("public.configuration-failed", "error", err.Error())
			return cancel
		}
		h.TLS = cert
	case "on":
		cert, err := hosting.LoadCertificate(filepath.Join(dir, "tls"))
		if err != nil {
			slog.Error("public.configuration-failed", "error", err.Error())
			return cancel
		}
		h.TLS = cert
		go cert.Watch(ctx)
	default:
		slog.Error("public.tls-invalid", "reason", "Set NEOSCO_PUBLIC_TLS to on, acme or off.")
		return cancel
	}
	publicPort := os.Getenv("NEOSCO_PUBLIC_PORT")
	if publicPort == "" {
		publicPort = "8080"
	}
	l, err := publicListener(h.Ports(), publicPort, true)
	if err != nil {
		slog.Error("public.listener-unavailable", "reason", "Check NEOSCO_PUBLIC_PORT.")
		return cancel
	}
	h.Address = l.Addr().String()
	stop := runListener(l, h, h.TLS)
	var redirect func()
	if port := os.Getenv("NEOSCO_REDIRECT_PORT"); port != "" && h.TLS != nil {
		plain, err := publicListener(h.Ports(), port, false)
		if err != nil {
			slog.Error("public.redirect-unavailable", "reason", "Check NEOSCO_REDIRECT_PORT.")
		} else {
			redirect = runListener(plain, h.TLS.Redirect(plain.Addr().String(), h.Address), nil)
		}
	}
	return func() {
		cancel()
		if redirect != nil {
			redirect()
		}
		stop()
	}
}
