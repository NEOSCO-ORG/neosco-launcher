package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/update"
)

func signManifest(t *testing.T, private ed25519.PrivateKey, manifest update.Manifest) []byte {
	t.Helper()
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]string{
		"payload":   base64.StdEncoding.EncodeToString(payload),
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(private, payload)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func updateFixture(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, []byte, string, *httptest.Server) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("synthetic launcher binary")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	manifest := update.Manifest{
		Schema:  1,
		Version: "0.2.0",
		Commit:  strings.Repeat("b", 40),
		Notes:   "Synthetic update notes",
		Artifacts: []update.Artifact{{
			OS: "linux", Arch: "amd64", Path: "launcher.bin", Size: int64(len(payload)), SHA256: sha,
		}},
	}
	manifest.Artifacts[0].OS = runtime.GOOS
	manifest.Artifacts[0].Arch = runtime.GOARCH
	envelope := signManifest(t, private, manifest)
	var calls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest.json":
			calls++
			w.Write(envelope)
		case "/releases/bad.json":
			w.Write([]byte("not signed"))
		case "/releases/launcher.bin":
			w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return public, private, payload, sha, server
}

func TestUpdateCheckAndSchedule(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	public, _, _, sha, server := updateFixture(t)
	exe := filepath.Join(t.TempDir(), "neosco-launcher")
	if err := os.WriteFile(exe, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	spawned := 0
	s.WithUpdates(public, exe, func() {})
	s.transport = server.Client().Transport
	s.updateSpawn = func(string, string, string) error { spawned++; return nil }
	w := request(t, s, "updates", "", owner, csrf, 200)
	var view map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view["current"] != "test" || view["intervalHours"] != float64(24) || view["keyConfigured"] != true || view["desktopManaged"] != false {
		t.Fatal("update view", w.Body.String(), err)
	}
	base := "updates/configure"
	for _, body := range []string{
		`{"url":"http://example.test/latest.json","intervalHours":12}`,
		`{"url":"https://example.test/latest.json","intervalHours":721}`,
		`{"url":"https://example.test/latest.json","intervalHours":12,"extra":true}`,
	} {
		request(t, s, base, body, owner, csrf, 400)
	}
	metadataURL := server.URL + "/releases/latest.json"
	request(t, s, base, fmt.Sprintf(`{"url":%q,"intervalHours":12}`, metadataURL), owner, csrf, 204)
	checked := request(t, s, "updates/check", "{}", owner, csrf, 200)
	var check update.CheckResult
	if err := json.Unmarshal(checked.Body.Bytes(), &check); err != nil || !check.Available || check.Version != "0.2.0" || check.SHA256 != sha || check.NextCheck <= time.Now().Unix() {
		t.Fatal("check response", checked.Body.String(), err)
	}
	viewW := request(t, s, "updates", "", owner, csrf, 200)
	if !strings.Contains(viewW.Body.String(), `"version":"0.2.0"`) || !strings.Contains(viewW.Body.String(), `"intervalHours":12`) {
		t.Fatal("stored update state", viewW.Body.String())
	}
	if spawned != 0 {
		t.Fatal("check installed automatically")
	}
	s.runUpdateDue(t.Context(), time.Unix(check.NextCheck-1, 0))
	s.runUpdateDue(t.Context(), time.Unix(check.NextCheck+1, 0))
	if spawned != 0 {
		t.Fatal("scheduled check installed automatically")
	}
	request(t, s, base, fmt.Sprintf(`{"url":%q,"intervalHours":0}`, server.URL+"/releases/bad.json"), owner, csrf, 204)
	if response := request(t, s, "updates", "", owner, csrf, 200); strings.Contains(response.Body.String(), `"check":`) {
		t.Fatal("showed the previous source after changing the URL")
	}
	request(t, s, "updates/check", "{}", owner, csrf, 422)
	viewW = request(t, s, "updates", "", owner, csrf, 200)
	if !strings.Contains(viewW.Body.String(), `"error"`) {
		t.Fatal("check failure not persisted", viewW.Body.String())
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"update.check"`) || !strings.Contains(audit, `"outcome":"failure"`) || !strings.Contains(audit, `"action":"update.configure"`) {
		t.Fatal("update check audit", audit)
	}
}

func TestUpdateDefaultsToPublicGitHubFeed(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	view := request(t, s, "updates", "", owner, csrf, 200)
	var body struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(view.Body.Bytes(), &body); err != nil || body.URL != update.DefaultMetadataURL {
		t.Fatal("default update source", view.Body.String(), err)
	}
	request(t, s, "updates/configure", `{"url":"","intervalHours":6}`, owner, csrf, 204)
	view = request(t, s, "updates", "", owner, csrf, 200)
	if err := json.Unmarshal(view.Body.Bytes(), &body); err != nil || body.URL != update.DefaultMetadataURL || !strings.Contains(view.Body.String(), `"intervalHours":6`) {
		t.Fatal("empty update URL did not select public feed", view.Body.String(), err)
	}
	if stored, err := s.db.UpdateConfig(); err != nil || stored.URL != update.DefaultMetadataURL {
		t.Fatal("public feed not stored", stored, err)
	}
}

func TestUpdateCheckCacheScope(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	public, _, _, _, server := updateFixture(t)
	s.WithUpdates(public, "engine", func() {})
	s.transport = server.Client().Transport
	metadata := server.URL + "/releases/latest.json"
	configure := func(hours int) {
		request(t, s, "updates/configure", fmt.Sprintf(`{"url":%q,"intervalHours":%d}`, metadata, hours), owner, csrf, 204)
	}
	hasCheck := func() bool {
		return strings.Contains(request(t, s, "updates", "", owner, csrf, 200).Body.String(), `"check":`)
	}
	configure(24)
	now := time.Now()
	s.runUpdateDue(t.Context(), now)
	if !hasCheck() {
		t.Fatal("no result after initial check")
	}
	s.version = "0.2.0"
	if hasCheck() {
		t.Fatal("offered an installed version again")
	}
	s.runUpdateDue(t.Context(), now.Add(time.Minute))
	if !hasCheck() {
		t.Fatal("old schedule blocked a check after upgrading")
	}
	configure(1)
	s.runUpdateDue(t.Context(), now.Add(2*time.Minute))
	view := request(t, s, "updates", "", owner, csrf, 200)
	var result struct{ Check update.CheckResult }
	if err := json.Unmarshal(view.Body.Bytes(), &result); err != nil || result.Check.NextCheck != now.Add(62*time.Minute).Unix() || result.Check.Available {
		t.Fatal("stale availability or check schedule", result.Check, err)
	}
	s.updateKey, _, _ = ed25519.GenerateKey(rand.Reader)
	if hasCheck() {
		t.Fatal("showed a check verified with another key")
	}
	t.Setenv("NEOSCO_UPDATE_OWNER", "package")
	if !strings.Contains(request(t, s, "updates", "", owner, csrf, 200).Body.String(), `"packageManaged":true`) {
		t.Fatal("package ownership missing from update view")
	}
}

func TestUpdateApplyAPI(t *testing.T) {
	s, code := newServer(t)
	s.WithLocalToken("local-token")
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	public, _, artifactData, sha, server := updateFixture(t)
	exe := filepath.Join(t.TempDir(), "neosco-launcher")
	if err := os.WriteFile(exe, []byte("old launcher"), 0755); err != nil {
		t.Fatal(err)
	}
	var spawnedPlan, helper string
	spawned := 0
	shutdown := make(chan struct{}, 1)
	s.WithUpdates(public, exe, func() { shutdown <- struct{}{} })
	s.transport = server.Client().Transport
	s.updateWatchdogSeconds = 5
	s.updateSpawn = func(executable, plan, log string) error {
		spawned++
		spawnedPlan, helper = plan, executable
		return nil
	}
	selfCheckErr := error(nil)
	s.updateSelfCheck = func(context.Context, string, string) error { return selfCheckErr }
	metadataURL := server.URL + "/releases/latest.json"
	request(t, s, "updates/configure", fmt.Sprintf(`{"url":%q,"intervalHours":24}`, metadataURL), owner, csrf, 204)
	body := fmt.Sprintf(`{"version":"0.2.0","sha256":%q,"confirm":true}`, sha)
	request(t, s, "updates/apply", strings.Replace(body, `"confirm":true`, `"confirm":false`, 1), owner, csrf, 400)
	request(t, s, "updates/apply", strings.Replace(body, sha, strings.Repeat("0", 64), 1), owner, csrf, 409)
	t.Setenv("NEOSCO_DESKTOP_MANAGED", "1")
	request(t, s, "updates/apply", body, owner, csrf, 409)
	t.Setenv("NEOSCO_DESKTOP_MANAGED", "0")
	t.Setenv("NEOSCO_UPDATE_OWNER", "package")
	request(t, s, "updates/apply", body, owner, csrf, 409)
	t.Setenv("NEOSCO_UPDATE_OWNER", "")
	selfCheckErr = update.ErrSelfCheck
	request(t, s, "updates/apply", body, owner, csrf, 422)
	selfCheckErr = nil
	if spawned != 0 {
		t.Fatal("spawned helper before self-check succeeded")
	}
	applied := request(t, s, "updates/apply", body, owner, csrf, 202)
	if !strings.Contains(applied.Body.String(), `"status":"restarting"`) || spawned != 1 || spawnedPlan == "" {
		t.Fatal("apply response", applied.Body.String(), spawned, spawnedPlan)
	}
	request(t, s, "updates/apply", body, owner, csrf, 409)
	if spawned != 1 {
		t.Fatal("duplicate update helper")
	}
	plan, err := update.LoadPlan(spawnedPlan)
	if err != nil || plan.Version != "0.2.0" || plan.PreviousVersion != "test" || plan.SHA256 != sha || plan.Executable != exe || plan.WatchdogSeconds != 5 || plan.ParentPID != os.Getpid() {
		t.Fatal("saved plan", plan, err)
	}
	if helper == exe || helper != plan.Backup {
		t.Fatal("helper must run from the backup so the original can be replaced")
	}
	if staged, err := os.ReadFile(plan.Staged); err != nil || string(staged) != string(artifactData) {
		t.Fatal("staged file", string(staged), err)
	}
	if backup, err := os.ReadFile(plan.Backup); err != nil || string(backup) != "old launcher" {
		t.Fatal("backup file", string(backup), err)
	}
	status, err := update.LoadStatus(update.StatusPath(s.db.DataDir()))
	if err != nil || status.State != "restarting" || status.TargetVersion != "0.2.0" {
		t.Fatal("restarting status", status, err)
	}
	status.State = "failed"
	if err = update.SaveStatus(update.StatusPath(s.db.DataDir()), status); err != nil {
		t.Fatal(err)
	}
	request(t, s, "updates/apply", body, owner, csrf, 409)
	if err = os.Remove(spawnedPlan); err != nil {
		t.Fatal(err)
	}
	request(t, s, "updates/apply", body, owner, csrf, 202)
	if spawned != 2 {
		t.Fatal("could not retry completed helper failure")
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"update.apply"`) {
		t.Fatal("apply not audited", audit)
	}
	shutdownReq := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://"+host+api+"update-shutdown", strings.NewReader("{}"))
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Origin", "http://"+host)
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("X-Neosco-Local-Token", token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w := shutdownReq(""); w.Code != 401 {
		t.Fatal("shutdown without credential", w.Code)
	}
	if w := shutdownReq("local-token"); w.Code != 202 {
		t.Fatal("shutdown request", w.Code, w.Body.String())
	}
	select {
	case <-shutdown:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown callback not invoked")
	}
}
