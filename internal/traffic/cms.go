package traffic

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"time"
)

const (
	cmsRows = 4
	cmsCols = 4096
	cmsMask = cmsCols - 1
)

// countMinSketch provides a fixed-memory overflow tier (4 x 4,096 uint32 = 64 KB)
// with per-instance random seeds and periodic counter halving so high-cardinality
// floods never fail closed or evict heavy hitters from the exact table.
type countMinSketch struct {
	seeds     [cmsRows]uint64
	rows      [cmsRows][cmsCols]uint32
	lastDecay time.Time
}

func newCountMinSketch(now time.Time) *countMinSketch {
	c := &countMinSketch{lastDecay: now}
	var buf [cmsRows * 8]byte
	_, _ = rand.Read(buf[:])
	for i := range cmsRows {
		c.seeds[i] = binary.LittleEndian.Uint64(buf[i*8 : (i+1)*8])
		if c.seeds[i] == 0 {
			c.seeds[i] = 0x9e3779b97f4a7c15 ^ uint64(i+1)
		}
	}
	return c
}

// hashRow computes a fast, allocation-free, keyed 64-bit hash for row i.
func (c *countMinSketch) hashRow(row int, key string) uint32 {
	h := uint64(14695981039346656037) ^ c.seeds[row]
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= 1099511628211
	}
	// Finalize with SplitMix64 avalanche for strong bit distribution.
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return uint32(h & cmsMask)
}

// decay halves all counters once per halfLife elapsed since lastDecay.
func (c *countMinSketch) decay(now time.Time, halfLife time.Duration) {
	if halfLife <= 0 {
		halfLife = 30 * time.Second
	}
	if c.lastDecay.IsZero() {
		c.lastDecay = now
		return
	}
	elapsed := now.Sub(c.lastDecay)
	if elapsed < halfLife {
		return
	}
	steps := int(elapsed / halfLife)
	if steps >= 32 {
		c.rows = [cmsRows][cmsCols]uint32{}
	} else {
		shift := uint(steps)
		for r := range cmsRows {
			for col := range cmsCols {
				c.rows[r][col] >>= shift
			}
		}
	}
	c.lastDecay = c.lastDecay.Add(time.Duration(steps) * halfLife)
}

func (c *countMinSketch) estimate(key string) uint32 {
	est := uint32(math.MaxUint32)
	for r := range cmsRows {
		v := c.rows[r][c.hashRow(r, key)]
		if v < est {
			est = v
		}
	}
	return est
}

// add uses conservative update: raise each row's counter only up to (min + delta)
// to minimize overestimation noise under high-cardinality floods.
func (c *countMinSketch) add(key string, delta uint32) uint32 {
	if delta == 0 {
		return c.estimate(key)
	}
	var cols [cmsRows]uint32
	est := uint32(math.MaxUint32)
	for r := range cmsRows {
		col := c.hashRow(r, key)
		cols[r] = col
		if v := c.rows[r][col]; v < est {
			est = v
		}
	}
	target := uint32(math.MaxUint32)
	if math.MaxUint32-est > delta {
		target = est + delta
	}
	for r := range cmsRows {
		if c.rows[r][cols[r]] < target {
			c.rows[r][cols[r]] = target
		}
	}
	return target
}

func (c *countMinSketch) nextDecaySeconds(now time.Time, halfLife time.Duration) int64 {
	if halfLife <= 0 {
		halfLife = 30 * time.Second
	}
	if c.lastDecay.IsZero() {
		return max(1, int64(math.Ceil(halfLife.Seconds())))
	}
	rem := halfLife - now.Sub(c.lastDecay)
	if rem <= 0 {
		return 1
	}
	return max(1, int64(math.Ceil(rem.Seconds())))
}
