//go:build !unix

package peerlist

import "os"

// openForRead opens path for reading. Elsewhere than unix there is no FIFO to
// block on; the descriptor's type is still judged before anything is read.
func openForRead(path string) (*os.File, error) {
	return os.Open(path) // #nosec G304 -- operator-supplied path from the environment, the peer list the carrier writes
}
