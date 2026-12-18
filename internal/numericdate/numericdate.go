// Package numericdate reads a JWT NumericDate (RFC 7519 section 2) the one way
// every grant here reads it.
//
// It exists because three packages each converted the decoded float64 with
// int64(f) and then compared through time.Unix: a value near or past 2^63
// wrapped negative on the way (and int64 of 1e300 is not even the same number
// on amd64 and arm64), so an `iat` or `nbf` "in the infinite future" passed a
// 60 second bound. A value is read only when it is a finite number of seconds
// from 1970 up to the end of year 9999; anything else is not a date, and the
// caller refuses it rather than guessing.
package numericdate

import "math"

// Max is 9999-12-31T23:59:59Z, the last second a four-digit year holds and far
// below anything that overflows time.Unix or an int64 sum with a skew.
const Max = 253402300799

// Read returns the whole seconds of v when v is a NumericDate in [0, Max].
// A fraction is truncated, as RFC 7519 allows a non-integer value.
func Read(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || f < 0 || f > Max {
		return 0, false
	}
	return int64(f), true
}
