package state

import "testing"

func TestSupervisionStartupModes(t *testing.T) {
	p := Supervision{Failures: 3, Backoff: 10, Limit: 3}
	if !p.Valid() || p.StartupMode() != "restore" {
		t.Fatal("default startup mode", p)
	}
	if p.StartupSeconds() != 8 {
		t.Fatal(p)
	}
	for _, n := range []int{-1, 1, 90, 120, 121} {
		p.StartSeconds = n
		if p.Valid() != (n > 0 && n <= 120) || p.Valid() && p.StartupSeconds() != n {
			t.Fatal(n, p)
		}
	}
	p.StartSeconds = 0
	for _, mode := range []string{"restore", "always", "manual"} {
		p.Startup = mode
		if !p.Valid() || p.StartupMode() != mode {
			t.Fatal("valid startup mode rejected", mode)
		}
	}
	p.Startup = "boot"
	if p.Valid() || p.StartupMode() != "restore" {
		t.Fatal("invalid startup mode accepted", p)
	}
}
