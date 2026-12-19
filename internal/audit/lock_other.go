//go:build !unix

package audit

import (
	"fmt"
	"os"
)

// noFollow is nothing here: the open is refused by lock anyway.
const noFollow = 0

// ownedByThisUser cannot be read here; lock refuses the open regardless.
func ownedByThisUser(os.FileInfo) bool { return true }

// lock refuses: without flock this platform cannot keep a journal to one
// process, and two appending to one file would interleave their records.
func lock(_ *os.File, path string) error {
	return fmt.Errorf("%s %s: this platform has no flock, so one process per journal cannot be held", Var, path)
}
