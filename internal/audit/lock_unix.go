//go:build unix

package audit

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// noFollow makes the open refuse a symlink put at the path after it was
// checked, rather than create the file it points at.
const noFollow = syscall.O_NOFOLLOW

// euid is this process's user, a variable so a test can be another user.
var euid = os.Geteuid

// ownedByThisUser answers whether fi belongs to this process's user.
func ownedByThisUser(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == euid()
}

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
