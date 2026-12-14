package state

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestTimeStepsAndRecovery(t *testing.T) {
	// RFC 6238 Appendix B, truncated to six digits.
	seed := []byte("12345678901234567890")
	now := time.Unix(59, 0)
	if MatchStep(seed, "287082", now) != 1 || MatchStep(seed, "287082", now.Add(90*time.Second)) != -1 {
		t.Fatal("unexpected time window")
	}
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Claim(Account{"owner", []byte{1}, []byte{2}}); err != nil {
		t.Fatal(err)
	}
	codes, err := s.Enroll("owner", seed, "287082", now)
	if err != nil || len(codes) != 10 {
		t.Fatal("enrollment failed", err)
	}
	if err = s.RotateKey("owner"); err != nil {
		t.Fatal(err)
	}
	if err = s.ConsumeFactor("owner", "287082", now, false); !errors.Is(err, ErrInvalid) {
		t.Fatal("enrollment replay")
	}
	later := time.Unix(1111111109, 0)
	if err = s.ConsumeFactor("owner", "081804", later, false); err != nil {
		t.Fatal(err)
	}
	if err = s.ConsumeFactor("owner", "081804", later, false); !errors.Is(err, ErrInvalid) {
		t.Fatal("time step replay")
	}
	if err = s.ConsumeFactor("owner", codes[0], later, false); err != nil {
		t.Fatal(err)
	}
	if err = s.ConsumeFactor("owner", codes[0], later, false); !errors.Is(err, ErrInvalid) {
		t.Fatal("recovery replay")
	}
	if err = s.ConsumeFactor("owner", codes[1], later, true); err != nil {
		t.Fatal(err)
	}
	if err = s.ConsumeFactor("owner", codes[2], later, false); !errors.Is(err, ErrInvalid) {
		t.Fatal("stale code")
	}
}
