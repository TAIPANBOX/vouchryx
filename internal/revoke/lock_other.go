//go:build !unix

package revoke

import (
	"fmt"
	"os"
)

// lockStore refuses: without flock this platform cannot hold invariant 38,
// and a store two processes could open would fail it silently.
func lockStore(path string) (*os.File, error) {
	return nil, fmt.Errorf("VOUCHRYX_REVOCATIONS_PATH %s: this platform has no flock, so one process per store cannot be held", path)
}
