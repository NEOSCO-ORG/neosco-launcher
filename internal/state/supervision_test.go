package state

import "testing"

func TestSupervisionStartupModes(t *testing.T) {
	p := Supervision{Failures: 3, Backoff: 10, Limit: 3}
	if !p.Valid() || p.StartupMode() != "restore" {
		t.Fatal("default startup mode", p)
	}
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
