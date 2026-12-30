package campaign

import "testing"

func TestStatusCode(t *testing.T) {
	for _, tc := range []struct {
		in   int
		want int32
	}{{0, 0}, {99, 0}, {100, 100}, {429, 429}, {599, 599}, {600, 0}} {
		if got := statusCode(tc.in); got != tc.want {
			t.Errorf("statusCode(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
