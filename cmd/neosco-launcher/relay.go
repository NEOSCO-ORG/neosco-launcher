package main

import (
	"context"
	"errors"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/admin"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
)

func relayAddress(plan state.PortPlan) (string, bool, error) {
	raw := strings.TrimSpace(os.Getenv("NEOSCO_RELAY_PORT"))
	if raw == "" {
		return "", false, nil
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 0 || port > 65535 || plan.Reserved(port) {
		return "", true, errors.New("choose NEOSCO_RELAY_PORT from 0 to 65535 outside the launcher port range")
	}
	host := strings.TrimSpace(os.Getenv("NEOSCO_RELAY_ADDR"))
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), true, nil
}

// startRelay opens the opt-in linked-launcher relay listener. HTTPS is used
// by default; plain HTTP requires the explicit NEOSCO_RELAY_TLS=off and
// NEOSCO_RELAY_ALLOW_HTTP=1 exception.
func startRelay(ctx context.Context, dir string, handler *admin.Server, plan state.PortPlan) func() {
	addr, enabled, err := relayAddress(plan)
	if !enabled {
		return func() {}
	}
	if err != nil {
		slog.Error("relay.configuration-failed", "error", err.Error())
		return func() {}
	}
	var cert *hosting.Certificate
	switch strings.TrimSpace(os.Getenv("NEOSCO_RELAY_TLS")) {
	case "", "on":
		cert, err = hosting.LoadCertificate(filepath.Join(dir, "tls"))
		if err != nil {
			slog.Error("relay.tls-unavailable", "error", err.Error())
			return func() {}
		}
	case "off":
		if os.Getenv("NEOSCO_RELAY_ALLOW_HTTP") != "1" {
			slog.Error("relay.tls-required", "reason", "Set NEOSCO_RELAY_TLS=off and NEOSCO_RELAY_ALLOW_HTTP=1 for an explicit plain-HTTP relay exception.")
			return func() {}
		}
	default:
		slog.Error("relay.configuration-failed", "reason", "Set NEOSCO_RELAY_TLS to on or off.")
		return func() {}
	}
	listener, err := listenOutside(plan, addr)
	if err != nil {
		slog.Error("relay.listener-unavailable", "error", err.Error())
		return func() {}
	}
	watchCtx, cancelWatch := context.WithCancel(ctx)
	if cert != nil {
		go cert.Watch(watchCtx)
	}
	slog.Info("relay.ready", "address", listener.Addr().String(), "tls", cert != nil)
	stop := runListener(listener, handler.RelayHandler(), cert)
	return func() {
		cancelWatch()
		stop()
	}
}
