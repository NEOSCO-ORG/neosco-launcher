package state

import (
	"crypto/rand"
	"crypto/sha256"
	"path/filepath"
	"testing"
)

func TestTelegramScopeAndExpiry(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	account := Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}
	must(s.Claim(account))
	_, owner, err := s.Lookup("owner")
	must(err)
	_, err = s.CreateEnvironment("owner", "lab", "Lab")
	must(err)
	_, err = s.CreateEnvironment("owner", "other", "Other")
	must(err)
	must(s.ConfigureUser("owner", Identity{Username: "alex", Roles: map[string]string{"other": "admin"}}, &account, true))
	_, alex, err := s.Lookup("alex")
	must(err)
	must(s.ConfigureAlert("owner", "save", AlertTarget{Name: "notify", Kind: "telegram", Environment: "lab"}, []byte("fixture")))
	must(s.SetReceiver(owner, "notify"))
	r, err := s.Receiver()
	must(err)
	r.Handle = "fixture_bot"
	must(s.ReceiverStatus(r, "connected"))
	if view, err := s.TelegramStatus(alex); err != nil || view.Status != "off" || view.Handle != "" {
		t.Fatal("receiver leaked")
	}
	if _, err = s.TelegramCode(alex, false); err != ErrInvalid {
		t.Fatal("out of scope")
	}
	code, err := s.TelegramCode(owner, false)
	must(err)
	_, err = s.db.Exec("UPDATE telegram_links SET expires=0")
	must(err)
	sender := sha256.Sum256([]byte(rand.Text()))
	c := TelegramCommand{Update: 1, Action: "pair", Sender: sender[:], Code: code}
	if msg, err := s.ApplyTelegram(r, c); err != nil || msg != "" {
		t.Fatal("expired pairing")
	}
	c.Update++
	c.Code, err = s.TelegramCode(owner, false)
	must(err)
	if msg, err := s.ApplyTelegram(r, c); err != nil || msg == "" {
		t.Fatal("pairing failed", err)
	}
	if _, err = s.ApplyTelegram(r, c); err != ErrMissing {
		t.Fatal("replayed update")
	}
	if _, err = s.TelegramCode(owner, true); err != nil {
		t.Fatal(err)
	}
	c.Update++
	c.Action = "status"
	if msg, err := s.ApplyTelegram(r, c); err != nil || msg != "" {
		t.Fatal("unlinked sender")
	}
}
