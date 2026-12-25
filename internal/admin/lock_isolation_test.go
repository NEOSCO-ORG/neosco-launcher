package admin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/fleet"
)

func totpCodeAt(seed []byte, now time.Time) string {
	mac := hmac.New(sha1.New, seed)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(now.Unix()/30)))
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[19]&15:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}

func TestLockIsolationDuringPasswordHash(t *testing.T) {
	s, code := newServer(t)
	password := rand.Text()
	ownerCookie, csrf := signIn(t, s, "owner", password, code)

	// Create a fleet link so we can exercise RelayHandler concurrently.
	linkW := request(t, s, "fleet/links", `{"name":"hub","role":"admin","ipAllow":["127.0.0.1/32"]}`, ownerCookie, csrf, 201)
	var created struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(linkW.Body.Bytes(), &created); err != nil || created.Token == "" {
		t.Fatalf("create link failed: %v %s", err, linkW.Body.String())
	}
	relayHandler := s.RelayHandler()

	// Open an SSE stream before blocking inside passwordHash so we can observe
	// a real 2-second keepalive tick while the login hash is still in flight.
	stream := newStreamRecorder()
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq := httptest.NewRequest("GET", "http://"+host+api+"events", nil).WithContext(sseCtx)
	sseReq.RemoteAddr = "127.0.0.1:12345"
	sseReq.Header.Set("Cookie", ownerCookie)
	sseDone := make(chan struct{})
	go func() {
		defer close(sseDone)
		s.ServeHTTP(stream, sseReq)
	}()
	waitStream := func(fragment string, timeout time.Duration) {
		t.Helper()
		deadline := time.After(timeout)
		for {
			if strings.Contains(stream.text(), fragment) {
				return
			}
			select {
			case <-stream.writable:
			case <-deadline:
				t.Fatalf("timed out waiting for %q in SSE stream; got %q", fragment, stream.text())
			}
		}
	}
	waitStream(": connected\n\n", 2*time.Second)

	hashStarted := make(chan struct{})
	releaseHash := make(chan struct{})
	var blockedOnce atomic.Bool
	s.hashFn = func(pw string, salt []byte) []byte {
		if blockedOnce.CompareAndSwap(false, true) {
			close(hashStarted)
			<-releaseHash
		}
		return passwordHash(pw, salt)
	}

	loginBody := fmt.Sprintf(`{"username":"owner","password":%q}`, password)
	loginDone := make(chan int, 1)
	go func() {
		req := httptest.NewRequest("POST", "http://"+host+api+"login", strings.NewReader(loginBody))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://"+host)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		loginDone <- w.Code
	}()

	select {
	case <-hashStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("login did not enter hashFn")
	}

	// 1. GET /overview must complete while login is blocked in hashFn.
	overviewDone := make(chan int, 1)
	go func() {
		req := httptest.NewRequest("GET", "http://"+host+api+"overview", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Cookie", ownerCookie)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		overviewDone <- w.Code
	}()
	select {
	case status := <-overviewDone:
		if status != http.StatusOK {
			t.Fatalf("overview status %d, want 200", status)
		}
	case <-time.After(1 * time.Second):
		close(releaseHash)
		t.Fatal("overview blocked behind in-flight login passwordHash")
	}

	// 2. RelayHandler request must complete while login is blocked in hashFn.
	relayDone := make(chan int, 1)
	go func() {
		req := httptest.NewRequest("GET", "http://"+host+api+"overview", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set(fleet.HeaderKey, created.Token)
		req.Header.Set(fleet.HeaderActor, "hub-op")
		req.Header.Set(fleet.HeaderDepth, "1")
		w := httptest.NewRecorder()
		relayHandler.ServeHTTP(w, req)
		relayDone <- w.Code
	}()
	select {
	case status := <-relayDone:
		if status != http.StatusOK {
			t.Fatalf("relay status %d, want 200", status)
		}
	case <-time.After(1 * time.Second):
		close(releaseHash)
		t.Fatal("RelayHandler blocked behind in-flight login passwordHash")
	}

	// 3. A second login waiting on hashSem must exit immediately when canceled.
	canceledCtx, cancelLogin := context.WithCancel(context.Background())
	canceledDone := make(chan struct{})
	go func() {
		defer close(canceledDone)
		req := httptest.NewRequest("POST", "http://"+host+api+"login", strings.NewReader(loginBody)).WithContext(canceledCtx)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://"+host)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
	}()
	time.Sleep(25 * time.Millisecond)
	cancelLogin()
	select {
	case <-canceledDone:
	case <-time.After(1 * time.Second):
		close(releaseHash)
		t.Fatal("canceled login did not exit hashSem queue immediately")
	}

	// 4. SSE keepalive tick (2s) must arrive while login is still blocked.
	waitStream(": keepalive\n\n", 4*time.Second)

	// Ensure the blocked login has not finished yet, then release it.
	select {
	case code := <-loginDone:
		t.Fatalf("login unexpectedly finished before releaseHash (status %d)", code)
	default:
	}
	close(releaseHash)
	select {
	case status := <-loginDone:
		if status != http.StatusNoContent {
			t.Fatalf("login status %d, want 204", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not finish after releaseHash")
	}

	sseCancel()
	<-sseDone
}

func TestConcurrentSessionTOTPConsistencyAndRevocation(t *testing.T) {
	s, code := newServer(t)
	ownerPass := rand.Text()
	ownerCookie, ownerCSRF := signIn(t, s, "owner", ownerPass, code)

	devPass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"dev","password":%q}`, devPass), ownerCookie, ownerCSRF, 204)
	devCookie, _ := signIn(t, s, "dev", devPass, "")

	// Continuously call current() for owner while owner confirms and disables TOTP.
	stopOwnerPoll := make(chan struct{})
	var ownerWG sync.WaitGroup
	for range 4 {
		ownerWG.Add(1)
		go func() {
			defer ownerWG.Done()
			req := httptest.NewRequest("GET", "http://"+host+api+"overview", nil)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Cookie", ownerCookie)
			for {
				select {
				case <-stopOwnerPoll:
					return
				default:
					_ = s.current(req)
				}
			}
		}()
	}

	startW := request(t, s, "totp/start", fmt.Sprintf(`{"password":%q}`, ownerPass), ownerCookie, ownerCSRF, 200)
	var started struct {
		Seed string `json:"seed"`
	}
	if err := json.Unmarshal(startW.Body.Bytes(), &started); err != nil || started.Seed == "" {
		t.Fatalf("totp/start decode: %v %s", err, startW.Body.String())
	}
	seedBytes, err := base32.StdEncoding.DecodeString(started.Seed)
	if err != nil {
		t.Fatalf("decode seed: %v", err)
	}

	confirmW := request(t, s, "totp/confirm", fmt.Sprintf(`{"code":%q}`, totpCodeAt(seedBytes, time.Now())), ownerCookie, ownerCSRF, 200)
	var confirmed struct {
		Codes []string `json:"codes"`
	}
	if err := json.Unmarshal(confirmW.Body.Bytes(), &confirmed); err != nil || len(confirmed.Codes) == 0 {
		t.Fatalf("totp/confirm decode: %v %s", err, confirmW.Body.String())
	}
	// Owner session must still be alive immediately after confirm.
	request(t, s, "overview", "", ownerCookie, "", 200)

	// Disable TOTP using a recovery code while current() is still hammering.
	request(t, s, "totp/disable", fmt.Sprintf(`{"password":%q,"code":%q}`, ownerPass, confirmed.Codes[0]), ownerCookie, ownerCSRF, 200)
	close(stopOwnerPoll)
	ownerWG.Wait()

	// Owner session must still be alive after disable.
	request(t, s, "overview", "", ownerCookie, "", 200)

	// Now hammer current() for dev while owner revokes dev via configureUser.
	stopDevPoll := make(chan struct{})
	var devWG sync.WaitGroup
	for range 4 {
		devWG.Add(1)
		go func() {
			defer devWG.Done()
			req := httptest.NewRequest("GET", "http://"+host+api+"overview", nil)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Cookie", devCookie)
			for {
				select {
				case <-stopDevPoll:
					return
				default:
					_ = s.current(req)
				}
			}
		}()
	}

	request(t, s, "users", `{"username":"dev","disabled":true}`, ownerCookie, ownerCSRF, 204)
	close(stopDevPoll)
	devWG.Wait()

	// Disabled account must be evicted and rejected on the next request.
	request(t, s, "overview", "", devCookie, "", 401)
}

func TestConcurrentSetupSingleUse(t *testing.T) {
	s, code := newServer(t)
	password := rand.Text()
	body := fmt.Sprintf(`{"username":"owner","password":%q,"setupCode":%q}`, password, code)

	const callers = 6
	start := make(chan struct{})
	type result struct {
		code int
		body string
	}
	results := make(chan result, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := httptest.NewRequest("POST", "http://"+host+api+"setup", strings.NewReader(body))
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", "http://"+host)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, req)
			results <- result{code: w.Code, body: w.Body.String()}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	succeeded := 0
	conflicts := 0
	for res := range results {
		switch res.code {
		case http.StatusNoContent:
			succeeded++
		case http.StatusConflict:
			if !strings.Contains(res.body, `"configured"`) {
				t.Fatalf("409 response missing configured code: %s", res.body)
			}
			conflicts++
		default:
			t.Fatalf("unexpected setup status %d: %s", res.code, res.body)
		}
	}
	if succeeded != 1 || conflicts != callers-1 {
		t.Fatalf("expected 1 success and %d conflicts, got %d successes and %d conflicts", callers-1, succeeded, conflicts)
	}
}
