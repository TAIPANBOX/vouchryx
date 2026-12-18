//go:build unix

package revoke

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lockStore takes the exclusive lock on path+".lock" and holds it on the
// returned file for as long as that stays open (invariant 38). flock is
// released by the kernel when the process ends however it ends, so a crash
// leaves no stale lock, the failure a PID file has. The lock file is never
// removed: a process that removed it while another held it would let a third
// create a new one and lock that.
//
// On a network filesystem the lock is only as good as that filesystem's
// support for flock; the launchers put the store on a local volume.
func lockStore(path string) (*os.File, error) {
	lp := path + ".lock"
	f, err := os.OpenFile(lp, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- beside the operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("opening the lock %s of VOUCHRYX_REVOCATIONS_PATH: %w", lp, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { // #nosec G115 -- a file descriptor fits an int
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: VOUCHRYX_REVOCATIONS_PATH %s is held by another process (lock %s). "+
				"One process owns a store: two would each answer for revocations the other cannot see. "+
				"Stop the other process, or give this one a store of its own", ErrStoreInUse, path, lp)
		}
		return nil, fmt.Errorf("locking VOUCHRYX_REVOCATIONS_PATH %s (lock %s): %w", path, lp, err)
	}
	return f, nil
}
