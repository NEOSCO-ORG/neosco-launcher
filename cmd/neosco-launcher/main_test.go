package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestBlockZeroOnly(t *testing.T) {
	var tried []string
	_, err := listen(state.DefaultPortPlan(), 20015, func(network, addr string) (net.Listener, error) {
		tried = append(tried, addr)
		return nil, syscall.EADDRINUSE
	})
	if err == nil || len(tried) != 16 || tried[0] != "127.0.0.1:20015" || tried[1] != "127.0.0.1:20000" {
		t.Fatal("unexpected fallback", tried)
	}
}

func TestServeRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	t.Setenv("NEOSCO_DATA_DIR", dir)
	t.Setenv("NEOSCO_ADMIN_PORT", "20010")
	t.Setenv("NEOSCO_PUBLIC_PORT", "0")
	t.Setenv("NEOSCO_COUNTRY_DATA_URLS", "off")
	occupied, err := net.Listen("tcp4", "127.0.0.1:20010")
	if err != nil && !addressInUse(err) {
		t.Fatal(err)
	}
	if occupied != nil {
		defer occupied.Close()
	}
	path := filepath.Join(dir, "runtime.json")
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithCancel(t.Context())
		var output bytes.Buffer
		done := make(chan error, 1)
		go func() { done <- run(ctx, []string{"serve"}, &output) }()
		t.Cleanup(cancel)
		var rt discovery
		for start := time.Now(); ; {
			select {
			case err := <-done:
				t.Fatal(err)
			default:
			}
			if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &rt) == nil {
				break
			}
			if time.Since(start) > 5*time.Second {
				t.Fatal("missing runtime file")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if strings.Contains(rt.URL, ":20010/") || !strings.HasPrefix(rt.URL, "http://127.0.0.1:") {
			t.Fatal("unsafe listener or no fallback")
		}
		if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
			t.Fatal("discovery file permissions")
		}
		if rt.LocalToken == "" {
			t.Fatal("missing local credential")
		}
		if rt.Version == "" || rt.PID <= 0 || rt.PublicAddress == "" || !strings.HasPrefix(rt.PublicAddress, "127.0.0.1:") {
			t.Fatal("incomplete desktop discovery", rt.Version, rt.PID, rt.PublicAddress)
		}
		res, err := http.Get(rt.URL)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatal("missing production UI")
		}
		var code bytes.Buffer
		err = run(ctx, []string{"setup-code"}, &code)
		if i == 0 {
			if err != nil || rt.SetupCode == "" || strings.TrimSpace(code.String()) != rt.SetupCode {
				t.Fatal("missing setup code")
			}
			body := fmt.Sprintf(`{"username":"user","password":"local-test-password","setupCode":%q}`, rt.SetupCode)
			req, err := http.NewRequest("POST", rt.URL+"api/v1/setup", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Origin", "http://"+req.URL.Host)
			req.Header.Set("Content-Type", "application/json")
			res, err = http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 204 {
				t.Fatal("setup failed", res.StatusCode)
			}
			data, err := os.ReadFile(path)
			if err != nil || bytes.Contains(data, []byte(rt.SetupCode)) || !bytes.Contains(data, []byte(rt.LocalToken)) {
				t.Fatal("runtime discovery contents after setup")
			}
			var login bytes.Buffer
			if err = run(ctx, []string{"login-url"}, &login); err != nil {
				t.Fatal("login-url failed", err)
			}
			link := strings.TrimSpace(login.String())
			parsed, err := url.Parse(link)
			if err != nil || parsed.Host != req.URL.Host || parsed.Query().Get("token") == "" || strings.Contains(login.String(), rt.LocalToken) {
				t.Fatal("invalid login URL")
			}
			client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			linked, err := client.Get(link)
			if err != nil {
				t.Fatal("one-time login request failed")
			}
			linked.Body.Close()
			if linked.StatusCode != 303 || linked.Header.Get("Location") != "/neosco-launcher/" || len(linked.Cookies()) != 1 {
				t.Fatal("one-time exchange failed", linked.StatusCode)
			}
			replay, err := client.Get(link)
			if err != nil {
				t.Fatal("one-time login request failed")
			}
			replay.Body.Close()
			if replay.StatusCode != 401 {
				t.Fatal("one-time link replayed", replay.StatusCode)
			}
		} else if err == nil || rt.SetupCode != "" {
			t.Fatal("setup repeated after restart")
		}
		// A browser can preconnect without ever sending a request.
		idle, err := net.DialTimeout("tcp4", res.Request.URL.Host, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer idle.Close()
		time.Sleep(30 * time.Millisecond)
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		// Publishing runtime.json precedes the ready message. Only read the
		// buffer once the serving goroutine has finished writing to it.
		if strings.Contains(output.String(), rt.LocalToken) {
			t.Fatal("local credential exposed")
		}
		if rt.SetupCode != "" && strings.Contains(output.String(), rt.SetupCode) {
			t.Fatal("setup code exposed")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("runtime file not removed")
		}
	}
}

func TestPublicFallbackAndNoDowngrade(t *testing.T) {
	occupied, err := publicListener(state.DefaultPortPlan(), "0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	_, port, err := net.SplitHostPort(occupied.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := publicListener(state.DefaultPortPlan(), port, true)
	if err != nil {
		t.Fatal(err)
	}
	fallback.Close()
	t.Setenv("NEOSCO_PUBLIC_TLS", "on")
	t.Setenv("NEOSCO_PUBLIC_PORT", "0")
	host := &hosting.Host{}
	stop := startPublic(t.Context(), t.TempDir(), host)
	defer stop()
	if host.Address != "" {
		t.Fatal("TLS failure exposed plaintext listener")
	}
}

func TestCustomManagementBlock(t *testing.T) {
	plan := state.PortPlan{First: 31000, Last: 31009, Size: 3}
	var tried []string
	_, err := listen(plan, 31002, func(network, addr string) (net.Listener, error) {
		tried = append(tried, addr)
		return nil, syscall.EADDRINUSE
	})
	if err == nil || strings.Join(tried, ",") != "127.0.0.1:31002,127.0.0.1:31000,127.0.0.1:31001" {
		t.Fatal(tried, err)
	}
	if l, err := publicListener(plan, "31009", true); err == nil {
		l.Close()
		t.Fatal("public listener in reserved range")
	}
	t.Setenv("NEOSCO_RELAY_PORT", "31003")
	if _, _, err := relayAddress(plan); err == nil {
		t.Fatal("relay in reserved range")
	}
}
