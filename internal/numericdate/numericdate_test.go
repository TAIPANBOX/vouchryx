package numericdate

import (
	"math"
	"testing"
)

func TestOnlyADateInRangeIsRead(t *testing.T) {
	for _, tc := range []struct {
		v    any
		want int64
		ok   bool
	}{
		{float64(0), 0, true},
		{float64(1787862197), 1787862197, true},
		{1787862197.9, 1787862197, true},
		{float64(Max), Max, true},
		{float64(Max + 1), 0, false},
		{float64(9223372036854774784), 0, false},
		{9.3e18, 0, false},
		{1e300, 0, false},
		{math.Inf(1), 0, false},
		{math.NaN(), 0, false},
		{float64(-1), 0, false},
		{"1787862197", 0, false},
		{nil, 0, false},
		{true, 0, false},
	} {
		got, ok := Read(tc.v)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Read(%#v) = %d, %v; want %d, %v", tc.v, got, ok, tc.want, tc.ok)
		}
	}
}
