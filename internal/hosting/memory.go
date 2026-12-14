package hosting

import (
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/shirou/gopsutil/v4/process"
)

// ResidentBytes samples only the verified leader. A missing reading cannot
// authorize a restart, including when a PID changes hands during the read.
func ResidentBytes(p state.Process) uint64 {
	if !alive(p) {
		return 0
	}
	proc, err := process.NewProcess(int32(p.PID))
	if err != nil {
		return 0
	}
	info, err := proc.MemoryInfo()
	if err != nil || info == nil || !alive(p) {
		return 0
	}
	return info.RSS
}

type memoryWindow struct {
	last, since time.Time
}

func (m *memoryWindow) sustained(now time.Time, rss uint64, p state.Supervision) bool {
	if p.MemoryMiB == 0 || rss <= uint64(p.MemoryMiB)<<20 {
		*m = memoryWindow{}
		return false
	}
	// A long sampling gap cannot demonstrate sustained usage.
	if m.since.IsZero() || now.Before(m.last) || now.Sub(m.last) > 15*time.Second {
		m.since = now
	}
	m.last = now
	return now.Sub(m.since) >= time.Duration(p.MemorySeconds)*time.Second
}
