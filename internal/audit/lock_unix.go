//go:build unix

package audit

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lock takes an exclusive, non-blocking flock on the journal itself, held
// while f stays open. The kernel releases it however the process ends.
func lock(f *os.File, path string) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { // #nosec G115 -- a file descriptor fits an int
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return fmt.Errorf("%w: %s %s is held by another process. One process owns a journal: "+
				"two appending to one file would interleave their records", ErrInUse, Var, path)
		}
		return fmt.Errorf("%s: locking %s: %w", Var, path, err)
	}
	return nil
}
