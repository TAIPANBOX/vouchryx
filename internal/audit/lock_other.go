//go:build !unix

package audit

import (
	"fmt"
	"os"
)

// lock refuses: without flock this platform cannot keep a journal to one
// process, and two appending to one file would interleave their records.
func lock(_ *os.File, path string) error {
	return fmt.Errorf("%s %s: this platform has no flock, so one process per journal cannot be held", Var, path)
}
