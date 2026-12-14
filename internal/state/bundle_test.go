package state

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecoveryDrill(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "live")
	s, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Claim(Account{"owner", []byte{1}, []byte{2}}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Enroll("owner", []byte("12345678901234567890"), "287082", time.Unix(59, 0)); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureAlert("owner", "save", AlertTarget{Name: "notify", Kind: "telegram"}, []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if err = s.SetReceiver(Identity{Username: "owner", Global: true}, "notify"); err != nil {
		t.Fatal(err)
	}
	scrape := rand.Text() + rand.Text()
	if err = s.SetScrapeToken("owner", scrape); err != nil || !s.AllowScrape(scrape) {
		t.Fatal("scrape configuration", err)
	}
	file := filepath.Join(root, "recovery.age")
	pass := rand.Text()
	if _, err = s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	config := Config{Kind: "static", Path: root}
	if err = s.ConfigureApp("owner", "lab", "site", config, true); err != nil {
		t.Fatal(err)
	}
	if err = s.Transition("owner", Application{Environment: "lab", Key: "site", Active: &config}, "start"); err != nil {
		t.Fatal(err)
	}
	if err = s.Backup(file, pass); err != nil {
		t.Fatal(err)
	}
	if err = s.Backup(file, pass); err == nil {
		t.Fatal("overwrote bundle")
	}
	if err = Restore(dir, file, pass); err == nil {
		t.Fatal("overwrote live state")
	}
	if err = s.RotateKey("owner"); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "restored")
	if err = Restore(destination, file, rand.Text()); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if err = Restore(destination, file, pass); err != nil {
		t.Fatal(err)
	}
	recovered, err := Open(destination, "")
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	if recovered.AllowScrape(scrape) {
		t.Fatal("restored scrape token")
	}
	if result, err := recovered.TelegramStatus(Identity{Username: "owner", Global: true}); err != nil || result.Status != "off" {
		t.Fatal("restored receiver", err)
	}
	apps, err := recovered.Applications("lab")
	if err != nil || len(apps) != 1 || apps[0].Active != nil {
		t.Fatal("restored application must be stopped")
	}
	if err = recovered.ConsumeFactor("owner", "081804", time.Unix(1111111109, 0), false); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Truncate(file, st.Size()-1); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(root, "broken")
	if err = Restore(broken, file, pass); err == nil {
		t.Fatal("accepted truncation")
	}
	if _, err = os.Stat(broken); !os.IsNotExist(err) {
		t.Fatal("published incomplete restore")
	}
}
