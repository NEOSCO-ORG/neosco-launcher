// Package capacity reads installation-wide resource limits for local operations.
package capacity

import (
	"fmt"
	"os"
	"strconv"

	"github.com/shirou/gopsutil/v4/disk"
)

type Policy struct {
	FreeMiB, FreePercent, DownloadMiB, ExpandedMiB, Files int64
}

func Read() (Policy, error) {
	p := Policy{FreeMiB: 500, FreePercent: 5, DownloadMiB: 512, ExpandedMiB: 2048, Files: 20000}
	for _, v := range []struct {
		name     string
		min, max int64
		field    *int64
	}{
		{"NEOSCO_MIN_FREE_MIB", 0, 1 << 30, &p.FreeMiB},
		{"NEOSCO_MIN_FREE_PERCENT", 0, 99, &p.FreePercent},
		{"NEOSCO_RELEASE_DOWNLOAD_MIB", 1, 1 << 20, &p.DownloadMiB},
		{"NEOSCO_RELEASE_EXPANDED_MIB", 1, 1 << 20, &p.ExpandedMiB},
		{"NEOSCO_RELEASE_MAX_FILES", 1, 1000000, &p.Files},
	} {
		if raw := os.Getenv(v.name); raw != "" {
			value, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || value < v.min || value > v.max {
				return Policy{}, fmt.Errorf("%s must be an integer between %d and %d", v.name, v.min, v.max)
			}
			*v.field = value
		}
	}
	return p, nil
}

func (p Policy) Fits(total, free, needed uint64) bool {
	percent := uint64(p.FreePercent)
	reserve := max(uint64(p.FreeMiB)<<20, total/100*percent+total%100*percent/100)
	return needed <= free && free-needed >= reserve
}

func Available(dir string, needed int64) bool {
	p, err := Read()
	if err != nil || needed < 0 {
		return false
	}
	usage, err := disk.Usage(dir)
	return err == nil && p.Fits(usage.Total, usage.Free, uint64(needed))
}
