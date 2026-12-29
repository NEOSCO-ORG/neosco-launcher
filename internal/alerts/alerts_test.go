package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type local func(*http.Request) (*http.Response, error)

func (f local) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestDeliveryFailureCategories(t *testing.T) {
	secret, _ := json.Marshal(Credentials{URL: "https://receiver.example.test/" + rand.Text(), Token: rand.Text() + rand.Text()})
	for code, want := range map[int]string{0: "network", 403: "authorization", 429: "rate", 500: "response", 204: ""} {
		transport := local(func(r *http.Request) (*http.Response, error) {
			if code == 0 {
				return nil, fmt.Errorf("private detail %s", r.URL)
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("private detail"))}, nil
		})
		if got := deliver(t.Context(), transport, state.Delivery{Kind: "webhook", Secret: secret, Event: "test"}); got != want {
			t.Fatalf("unexpected failure category for %d", code)
		}
	}
}
func TestDelivery(t *testing.T) {
	for _, kind := range []string{"telegram", "slack", "discord", "teams", "webhook"} {
		t.Run(kind, func(t *testing.T) {
			c := Credentials{URL: "https://receiver.example.test/" + rand.Text()}
			if kind == "telegram" {
				c = Credentials{Chat: "-101", Token: "123:" + rand.Text()}
			}
			if kind == "webhook" {
				c.Token = rand.Text() + rand.Text()
			}
			data, _ := json.Marshal(c)
			d := state.Delivery{Kind: kind, Secret: data, Event: "opened", Incident: 71, Reason: "Backup failed", Environment: "lab", App: "test"}
			code, reply := 200, `{"ok":true}`
			calls := 0
			mock := local(func(r *http.Request) (*http.Response, error) {
				calls++
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != "POST" || !strings.Contains(string(body), "Backup failed") || c.Token != "" && strings.Contains(string(body), c.Token) {
					t.Fatal("unexpected alert")
				}
				if kind == "telegram" && (r.URL.Host != "api.telegram.org" || r.URL.Path != "/bot"+c.Token+"/sendMessage" || !strings.Contains(string(body), `"chat_id":"-101"`)) {
					t.Fatal("invalid telegram destination")
				}
				if kind == "webhook" {
					mac := hmac.New(sha256.New, []byte(c.Token))
					mac.Write([]byte(r.Header.Get("X-Neosco-Timestamp") + "."))
					mac.Write(body)
					if r.Header.Get("X-Neosco-Signature") != fmt.Sprintf("sha256=%x", mac.Sum(nil)) {
						t.Fatal("incorrect signature")
					}
				}
				return &http.Response{StatusCode: code, Header: http.Header{"Location": {"https://other.example.test/"}}, Body: io.NopCloser(strings.NewReader(reply))}, nil
			})
			if !Send(t.Context(), mock, d) {
				t.Fatal("delivery")
			}
			code = 307
			if Send(t.Context(), mock, d) || calls != 2 {
				t.Fatal("redirect accepted")
			}
			code, reply = 200, `{"ok":false}`
			if kind == "telegram" && Send(t.Context(), mock, d) {
				t.Fatal("failure reported success")
			}
		})
	}
}

func openAlertStore(tb testing.TB) *state.Store {
	tb.Helper()
	db, err := state.Open(filepath.Join(tb.TempDir(), "data"), "")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { db.Close() })
	creds := state.Account{Username: "owner", Salt: make([]byte, 16), Hash: make([]byte, 32)}
	if err = db.Claim(creds); err != nil {
		tb.Fatal(err)
	}
	return db
}

func saveSlackTarget(tb testing.TB, db *state.Store, name, url string) {
	tb.Helper()
	secret, err := json.Marshal(Credentials{URL: url})
	if err != nil {
		tb.Fatal(err)
	}
	target := state.AlertTarget{Name: name, Kind: "slack"}
	if err = db.ConfigureAlert("owner", "save", target, secret); err != nil {
		tb.Fatal(err)
	}
}

func BenchmarkRunWithStalledTarget(b *testing.B) {
	var totalHealthy time.Duration
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		db := openAlertStore(b)
		saveSlackTarget(b, db, "stalled", "https://stalled.example.test/hook")
		const healthyCount = 5
		for j := range healthyCount {
			name := fmt.Sprintf("healthy-%d", j)
			saveSlackTarget(b, db, name, fmt.Sprintf("https://healthy-%d.example.test/hook", j))
		}
		if err := db.ConfigureAlert("owner", "test", state.AlertTarget{Name: "stalled"}, nil); err != nil {
			b.Fatal(err)
		}
		for j := range healthyCount {
			name := fmt.Sprintf("healthy-%d", j)
			if err := db.ConfigureAlert("owner", "test", state.AlertTarget{Name: name}, nil); err != nil {
				b.Fatal(err)
			}
		}

		var healthyDone atomic.Int32
		allHealthy := make(chan struct{})
		mock := local(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "stalled.example.test" {
				timer := time.NewTimer(2 * time.Second)
				defer timer.Stop()
				select {
				case <-timer.C:
					return &http.Response{StatusCode: 504, Body: io.NopCloser(strings.NewReader("timeout"))}, nil
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			}
			if healthyDone.Add(1) == healthyCount {
				close(allHealthy)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		b.StartTimer()
		start := time.Now()
		go func() {
			defer close(done)
			Run(ctx, db, mock)
		}()

		select {
		case <-allHealthy:
		case <-time.After(5 * time.Second):
			cancel()
			<-done
			b.Fatal("timed out waiting for healthy targets")
		}
		elapsed := time.Since(start)
		b.StopTimer()
		totalHealthy += elapsed
		cancel()
		<-done
	}
	b.ReportMetric(float64(totalHealthy.Milliseconds())/float64(b.N), "healthy_ms/op")
}

func TestRunIsolatesStalledTarget(t *testing.T) {
	db := openAlertStore(t)
	saveSlackTarget(t, db, "stalled", "https://stalled.example.test/hook")
	const healthyCount = 5
	for i := range healthyCount {
		name := fmt.Sprintf("healthy-%d", i)
		saveSlackTarget(t, db, name, fmt.Sprintf("https://healthy-%d.example.test/hook", i))
	}
	if err := db.ConfigureAlert("owner", "test", state.AlertTarget{Name: "stalled"}, nil); err != nil {
		t.Fatal(err)
	}
	for i := range healthyCount {
		name := fmt.Sprintf("healthy-%d", i)
		if err := db.ConfigureAlert("owner", "test", state.AlertTarget{Name: name}, nil); err != nil {
			t.Fatal(err)
		}
	}

	stalledStarted := make(chan struct{})
	var healthyDone atomic.Int32
	allHealthy := make(chan struct{})
	mock := local(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "stalled.example.test" {
			close(stalledStarted)
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-timer.C:
				return &http.Response{StatusCode: 504, Body: io.NopCloser(strings.NewReader("timeout"))}, nil
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}
		if healthyDone.Add(1) == healthyCount {
			close(allHealthy)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		Run(ctx, db, mock)
	}()

	select {
	case <-allHealthy:
	case <-time.After(200 * time.Millisecond):
		cancel()
		<-done
		t.Fatalf("healthy targets waited behind stalled target (completed %d/%d in %v)", healthyDone.Load(), healthyCount, time.Since(start))
	}
	elapsed := time.Since(start)
	if elapsed >= 200*time.Millisecond {
		cancel()
		<-done
		t.Fatalf("expected healthy targets to finish in <200ms, took %v", elapsed)
	}

	select {
	case <-stalledStarted:
	case <-time.After(200 * time.Millisecond):
		cancel()
		<-done
		t.Fatal("stalled target never started")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("alerts.Run did not exit after cancellation")
	}
}

func TestRunPreservesPerTargetOrder(t *testing.T) {
	db := openAlertStore(t)
	saveSlackTarget(t, db, "same-target", "https://same.example.test/hook")
	now := time.Now()
	if err := db.Report(state.Incident{Reason: "Low disk space", Critical: true}, true, now); err != nil {
		t.Fatal(err)
	}
	if err := db.Report(state.Incident{Reason: "Low disk space", Critical: true}, false, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	var active atomic.Int32
	var maxActive atomic.Int32
	var mu sync.Mutex
	var events []string
	bothDone := make(chan struct{})

	mock := local(func(r *http.Request) (*http.Response, error) {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer active.Add(-1)

		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		text := string(body)
		if strings.Contains(text, "opened") {
			// Hold the first event briefly to prove the second event does not overlap.
			time.Sleep(40 * time.Millisecond)
		}

		mu.Lock()
		switch {
		case strings.Contains(text, "opened"):
			events = append(events, "opened")
		case strings.Contains(text, "recovered"):
			events = append(events, "recovered")
		default:
			events = append(events, text)
		}
		count := len(events)
		mu.Unlock()
		if count == 2 {
			close(bothDone)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		Run(ctx, db, mock)
	}()

	select {
	case <-bothDone:
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatal("timed out waiting for sequential events on same target")
	}
	elapsed := time.Since(start)
	cancel()
	<-done

	if maxActive.Load() != 1 {
		t.Fatalf("expected at most 1 concurrent delivery for same target, got %d", maxActive.Load())
	}
	if len(events) != 2 || events[0] != "opened" || events[1] != "recovered" {
		t.Fatalf("expected [opened recovered], got %v", events)
	}
	if elapsed >= time.Second {
		t.Fatalf("expected follow-up event to dispatch promptly on completion, took %v", elapsed)
	}
}

func TestRunFailureBackoffAndRetryLimit(t *testing.T) {
	db := openAlertStore(t)
	saveSlackTarget(t, db, "flaky", "https://flaky.example.test/hook")
	if err := db.ConfigureAlert("owner", "test", state.AlertTarget{Name: "flaky"}, nil); err != nil {
		t.Fatal(err)
	}

	called := make(chan struct{}, 4)
	mock := local(func(r *http.Request) (*http.Response, error) {
		called <- struct{}{}
		return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader("error"))}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, db, mock)
	}()

	select {
	case <-called:
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatal("timed out waiting for failed delivery attempt")
	}

	// Wait briefly for FinishDelivery to commit the failed status.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		targets, err := db.AlertTargets()
		if err != nil {
			cancel()
			<-done
			t.Fatal(err)
		}
		if len(targets) == 1 && targets[0].Status == "failed" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	targets, err := db.AlertTargets()
	if err != nil || len(targets) != 1 || targets[0].Status != "failed" || targets[0].Failure != "response" {
		t.Fatalf("expected status failed, got %+v, %v", targets, err)
	}

	// Confirm 1-minute backoff is active now.
	now := time.Now()
	if _, err = db.NextDelivery(now); err != sql.ErrNoRows {
		t.Fatalf("expected delivery to be backed off, got %v", err)
	}

	// Attempt 2 at +65s (still fails, stays queued for 3rd attempt).
	t2 := now.Add(65 * time.Second)
	d2, err := db.NextDelivery(t2)
	if err != nil {
		t.Fatalf("expected 2nd attempt after 1m backoff, got %v", err)
	}
	if err = db.FinishDelivery(d2, Send(context.Background(), mock, d2), t2); err != nil {
		t.Fatal(err)
	}
	if _, err = db.NextDelivery(t2); err != sql.ErrNoRows {
		t.Fatalf("expected delivery to back off after 2nd failure, got %v", err)
	}

	// Attempt 3 at +130s (fails and is deleted after 3 attempts).
	t3 := t2.Add(65 * time.Second)
	d3, err := db.NextDelivery(t3)
	if err != nil {
		t.Fatalf("expected 3rd attempt after 1m backoff, got %v", err)
	}
	if err = db.FinishDelivery(d3, Send(context.Background(), mock, d3), t3); err != nil {
		t.Fatal(err)
	}
	if _, err = db.NextDelivery(t3.Add(10 * time.Minute)); err != sql.ErrNoRows {
		t.Fatalf("expected delivery to be deleted after 3 failed attempts, got %v", err)
	}
}

func TestRunTargetReplacedInFlight(t *testing.T) {
	db := openAlertStore(t)
	saveSlackTarget(t, db, "replaceable", "https://old.example.test/hook")
	if err := db.ConfigureAlert("owner", "test", state.AlertTarget{Name: "replaceable"}, nil); err != nil {
		t.Fatal(err)
	}

	inFlight := make(chan struct{})
	release := make(chan struct{})
	mock := local(func(r *http.Request) (*http.Response, error) {
		close(inFlight)
		<-release
		return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader("fail"))}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, db, mock)
	}()

	select {
	case <-inFlight:
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatal("delivery did not start")
	}

	newSecret, _ := json.Marshal(Credentials{URL: "https://new.example.test/hook"})
	if err := db.ConfigureAlert("owner", "replace", state.AlertTarget{Name: "replaceable", Kind: "slack"}, newSecret); err != nil {
		close(release)
		cancel()
		<-done
		t.Fatal(err)
	}
	close(release)
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done

	targets, err := db.AlertTargets()
	if err != nil || len(targets) != 1 {
		t.Fatalf("unexpected targets: %+v, %v", targets, err)
	}
	if targets[0].Status != "" || targets[0].Updated != 0 {
		t.Fatalf("replaced target status was overwritten by stale in-flight delivery: %+v", targets[0])
	}
}

func TestRunShutdownWaitsForInFlight(t *testing.T) {
	db := openAlertStore(t)
	saveSlackTarget(t, db, "slow", "https://slow.example.test/hook")
	if err := db.ConfigureAlert("owner", "test", state.AlertTarget{Name: "slow"}, nil); err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	var workerFinished atomic.Bool
	mock := local(func(r *http.Request) (*http.Response, error) {
		close(started)
		<-r.Context().Done()
		time.Sleep(50 * time.Millisecond)
		workerFinished.Store(true)
		return nil, r.Context().Err()
	})

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		Run(ctx, db, mock)
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		cancel()
		<-runDone
		t.Fatal("in-flight Send did not start")
	}

	cancel()
	select {
	case <-runDone:
	case <-time.After(time.Second):
		t.Fatal("alerts.Run did not exit cleanly after context cancellation")
	}
	if !workerFinished.Load() {
		t.Fatal("alerts.Run returned before in-flight worker goroutine finished")
	}
}

func TestRunBoundsConcurrency(t *testing.T) {
	db := openAlertStore(t)
	const totalTargets = 12
	for i := range totalTargets {
		name := fmt.Sprintf("target-%02d", i)
		saveSlackTarget(t, db, name, fmt.Sprintf("https://%s.example.test/hook", name))
		if err := db.ConfigureAlert("owner", "test", state.AlertTarget{Name: name}, nil); err != nil {
			t.Fatal(err)
		}
	}

	var active atomic.Int32
	var maxActive atomic.Int32
	var completed atomic.Int32
	allDone := make(chan struct{})

	mock := local(func(r *http.Request) (*http.Response, error) {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		active.Add(-1)
		if completed.Add(1) == totalTargets {
			close(allDone)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, db, mock)
	}()

	select {
	case <-allDone:
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Fatalf("timed out waiting for %d targets (completed %d)", totalTargets, completed.Load())
	}
	cancel()
	<-done

	if maxActive.Load() > maxConcurrentDeliveries {
		t.Fatalf("concurrency exceeded limit %d: got %d", maxConcurrentDeliveries, maxActive.Load())
	}
	if maxActive.Load() < 2 {
		t.Fatalf("expected concurrent dispatch across independent targets, max active was %d", maxActive.Load())
	}
}
