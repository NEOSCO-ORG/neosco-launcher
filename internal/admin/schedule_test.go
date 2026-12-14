package admin

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScheduledBackups(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	base := "environments/lab/databases"
	call := func(op, body string, want int) string {
		return request(t, s, base+"/store/"+op, body, owner, csrf, want).Body.String()
	}
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	request(t, s, base, `{"profile":{"engine":"sqlite","key":"store"},"create":true}`, owner, csrf, 204)
	call("backup", "{}", 204)
	call("schedule", "{}", 400)
	call("schedule", `{"hours":1,"keep":0,"encrypt":false}`, 400)
	call("schedule", `{"hours":1,"keep":1,"encrypt":true}`, 422)
	first, second := rand.Text(), rand.Text()
	set := func(pass string, keep int) {
		call("schedule", fmt.Sprintf(`{"hours":1,"keep":%d,"encrypt":true,"password":%q}`, keep, pass), 204)
	}
	set(first, 2)
	now := time.Now().Add(2 * time.Hour)
	s.databaseJobs.Store("lab/store", true)
	s.runDue(t.Context(), now)
	s.databaseJobs.Delete("lab/store")
	if count := strings.Count(call("backups", "", 200), `"id"`); count != 1 {
		t.Fatal("ran while busy")
	}
	s.runDue(t.Context(), now)
	s.runDue(t.Context(), now)
	history, err := s.db.Snapshots("lab", "store")
	if err != nil || len(history) != 2 || !history[0].Encrypted || !history[0].Scheduled || history[0].Wrapped == "" {
		t.Fatal("missing protected backup")
	}
	old := history[0]
	set(second, 2)
	s.runDue(t.Context(), now)
	if info := call("schedule", "", 200) + call("backups", "", 200); strings.Contains(info, old.Wrapped) || strings.Contains(info, first) || strings.Contains(info, second) || !strings.Contains(info, "success") {
		t.Fatal("schedule status or disclosure")
	}
	restore := func(pass string, want int) {
		call("restore", fmt.Sprintf(`{"id":%q,"password":%q,"confirm":"lab/store"}`, old.ID, pass), want)
	}
	restore(second, 422)
	restore(first, 204)
	set("", 1)
	path := s.db.DatabasePath("lab", "store")
	if err = os.Rename(path, path+".off"); err != nil {
		t.Fatal(err)
	}
	s.runDue(t.Context(), now)
	if !strings.Contains(call("schedule", "", 200), "failed") || strings.Count(call("backups", "", 200), `"id"`) != 3 {
		t.Fatal("failed run pruned history")
	}
	if err = os.Rename(path+".off", path); err != nil {
		t.Fatal(err)
	}
	s.runDue(t.Context(), now.Add(2*time.Hour))
	history, err = s.db.Snapshots("lab", "store")
	if err != nil || len(history) != 2 || history[1].Scheduled || !history[0].Scheduled || history[0].ID == old.ID {
		t.Fatal("retention")
	}
	if _, err = os.Stat(filepath.Join(filepath.Dir(path), "backups", old.ID)); !os.IsNotExist(err) {
		t.Fatal("expired backup directory still present")
	}
	call("schedule", `{"hours":0}`, 204)
	s.runDue(t.Context(), now.Add(5*time.Hour))
	if !strings.Contains(call("backups", "", 200), history[0].ID) {
		t.Fatal("disabled schedule ran")
	}
}
