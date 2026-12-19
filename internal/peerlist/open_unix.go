//go:build unix

package peerlist

import (
	"os"
	"syscall"
)

// openForRead opens path for reading without blocking: a FIFO or a device
// opens at once and is then refused by its descriptor's type.
func openForRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- operator-supplied path from the environment, the peer list the carrier writes
}
