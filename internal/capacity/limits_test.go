package capacity

import "testing"

func TestReserve(t *testing.T) {
	t.Setenv("NEOSCO_MIN_FREE_MIB", "1")
	t.Setenv("NEOSCO_MIN_FREE_PERCENT", "10")
	t.Setenv("NEOSCO_RELEASE_DOWNLOAD_MIB", "13")
	p, err := Read()
	if err != nil || p.DownloadMiB != 13 {
		t.Fatal(p, err)
	}
	const m = 1 << 20
	for _, c := range []struct {
		total, free, needed uint64
		ok                  bool
	}{
		{5 * m, m, 1, false}, {20 * m, 3 * m, m, true}, {20 * m, 3 * m, m + 1, false}, {20 * m, 1, ^uint64(0), false},
	} {
		if p.Fits(c.total, c.free, c.needed) != c.ok {
			t.Fatal(c)
		}
	}
	for _, raw := range []string{"-1", "100", "overflow"} {
		t.Setenv("NEOSCO_MIN_FREE_PERCENT", raw)
		if _, err = Read(); err == nil {
			t.Fatal(raw)
		}
	}
}
