package hosting

import (
	"os"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestMemoryWindow(t *testing.T) {
	policy := state.Supervision{Failures: 2, Backoff: 5, Limit: 1, MemoryMiB: 2, MemorySeconds: 10}
	if !policy.Valid() {
		t.Fatal("rejected valid threshold")
	}
	var m memoryWindow
	now := time.Now()
	for _, tc := range []struct {
		seconds int
		mib     uint64
		high    bool
	}{
		{0, 3, false}, {5, 2, false}, {10, 3, false}, {15, 0, false},
		{20, 3, false}, {40, 3, false}, {45, 3, false}, {50, 3, true}, {55, 1, false},
	} {
		if m.sustained(now.Add(time.Duration(tc.seconds)*time.Second), tc.mib<<20, policy) != tc.high {
			t.Fatalf("unexpected result at %d", tc.seconds)
		}
	}
	policy.MemoryMiB = 0
	if policy.Valid() {
		t.Fatal("window without threshold")
	}
	policy.MemorySeconds = 0
	policy.MemoryRestart = true
	if policy.Valid() {
		t.Fatal("restart without threshold")
	}
	p, err := identify(os.Getpid())
	if err != nil || ResidentBytes(p) == 0 {
		t.Fatal("current process unavailable", err)
	}
	p.Started++
	if ResidentBytes(p) != 0 {
		t.Fatal("read unverified process")
	}
}
