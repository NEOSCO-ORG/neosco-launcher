package releases

import "testing"

func TestPlatformAndPin(t *testing.T) {
	a := Artifact{Component: "service", Version: "1.0.0", OS: "linux", Arch: "amd64", SHA: "a"}
	b := a
	b.Version = "2.0.0"
	b.Arch = "*"
	c := a
	c.Version = "3.0.0-beta.1"
	items := []Artifact{a, b, c}
	for _, tc := range []struct {
		pin     string
		preview bool
		want    string
	}{{"", false, a.Version}, {b.Version, false, b.Version}, {"", true, c.Version}} {
		got, err := Select(items, "service", "", "linux", "amd64", tc.pin, tc.preview)
		if err != nil || got.Version != tc.want {
			t.Fatal("selection failed", err)
		}
	}
	for _, base := range []string{"http://example.invalid", "https://test@example.invalid", "https://example.invalid?x=y"} {
		if _, err := New(base, "", nil); err != ErrURL {
			t.Error("accepted invalid base")
		}
	}
}

func TestConflictsOnlyAtWinningRank(t *testing.T) {
	a := Artifact{Component: "site", Version: "1.0.0", OS: "*", Arch: "*", SHA: "a"}
	b, newer := a, a
	b.Compatibility.API = "v2"
	if _, err := Select([]Artifact{a, b}, "site", "", "linux", "amd64", "", false); err != ErrConflict {
		t.Fatal("conflicting compatibility for identical bytes", err)
	}
	b = a
	b.SHA = "b"
	newer.Version = "2.0.0"
	for _, items := range [][]Artifact{{a, b, newer}, {newer, b, a}, {a, newer, b}} {
		if item, err := Select(items, "site", "", "linux", "amd64", "", false); err != nil || item.Version != newer.Version {
			t.Fatal(item, err)
		}
		if _, err := Select(items, "site", "", "linux", "amd64", a.Version, false); err != ErrConflict {
			t.Fatal(err)
		}
	}
}
