package main

import (
	"bytes"
	"context"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestRelayAddressConfiguration(t *testing.T) {
	t.Setenv("NEOSCO_RELAY_PORT", "")
	if _, enabled, err := relayAddress(state.DefaultPortPlan()); enabled || err != nil {
		t.Fatal("relay listener enabled by default")
	}
	t.Setenv("NEOSCO_RELAY_PORT", "9443")
	t.Setenv("NEOSCO_RELAY_ADDR", "")
	if addr, enabled, err := relayAddress(state.DefaultPortPlan()); !enabled || err != nil || addr != "127.0.0.1:9443" {
		t.Fatal("default relay address", addr, enabled, err)
	}
	t.Setenv("NEOSCO_RELAY_ADDR", "0.0.0.0")
	if addr, enabled, err := relayAddress(state.DefaultPortPlan()); !enabled || err != nil || addr != "0.0.0.0:9443" {
		t.Fatal("explicit relay bind", addr, enabled, err)
	}
	for _, bad := range []string{"bad", "-1", "70000", "20005"} {
		t.Setenv("NEOSCO_RELAY_PORT", bad)
		if _, enabled, err := relayAddress(state.DefaultPortPlan()); !enabled || err == nil {
			t.Fatal("invalid relay port accepted", bad)
		}
	}
}

func TestRelayListenerWiring(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	dir := filepath.Join(t.TempDir(), "private")
	t.Setenv("NEOSCO_DATA_DIR", dir)
	t.Setenv("NEOSCO_ADMIN_PORT", "20011")
	t.Setenv("NEOSCO_PUBLIC_PORT", "0")
	t.Setenv("NEOSCO_RELAY_PORT", strconv.Itoa(port))
	t.Setenv("NEOSCO_RELAY_ADDR", "127.0.0.1")
	t.Setenv("NEOSCO_RELAY_TLS", "off")
	t.Setenv("NEOSCO_RELAY_ALLOW_HTTP", "1")
	t.Setenv("NEOSCO_COUNTRY_DATA_URLS", "off")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"serve"}, &bytes.Buffer{}) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "runtime.json")); err == nil {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("launcher did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	client := http.Client{Timeout: 2 * time.Second}
	res, err := client.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/neosco-launcher/api/v1/node-status")
	if err != nil {
		t.Fatal("relay listener not reachable", err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatal("relay listener expected credential rejection", res.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
