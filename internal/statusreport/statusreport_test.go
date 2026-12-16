package statusreport

import (
	"testing"
	"time"
)

func TestIngressMayBeDown(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-time.Hour)
	old := now.Add(-QuietPhoneAPI)
	cases := []struct {
		name string
		r    Report
		want bool
	}{
		{"paired, never a request", Report{Phone: Paired, FrontRunning: true}, true},
		{"paired, quiet for the limit", Report{Phone: Paired, FrontRunning: true, LastPhone: &old}, true},
		{"paired, recent request", Report{Phone: Paired, FrontRunning: true, LastPhone: &recent}, false},
		{"no phone", Report{Phone: NotPaired, FrontRunning: true}, false},
		{"shut out", Report{Phone: ShutOut, FrontRunning: true}, false},
		{"front not running", Report{Phone: Paired}, false},
	}
	for _, c := range cases {
		if got := c.r.IngressMayBeDown(now); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
