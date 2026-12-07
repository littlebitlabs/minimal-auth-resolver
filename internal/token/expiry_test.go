package token

import (
	"testing"
	"time"
)

func TestParseExpiry(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	if got, err := ParseExpiry("90d", now); err != nil || !got.Equal(now.Add(90*24*time.Hour)) {
		t.Fatalf("90d: %v %v", got, err)
	}
	if got, err := ParseExpiry("12h", now); err != nil || !got.Equal(now.Add(12*time.Hour)) {
		t.Fatalf("12h: %v %v", got, err)
	}
	if got, err := ParseExpiry("never", now); err != nil || got != nil {
		t.Fatalf("never must be explicit and nil: %v %v", got, err)
	}
	for _, bad := range []string{"", "d", "90", "0d", "-1d", "1w", "soon", "1.5d", "+5d", " 5d", "-1d"} {
		if _, err := ParseExpiry(bad, now); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}
