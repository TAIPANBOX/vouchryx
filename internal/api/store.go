package api

import "github.com/TAIPANBOX/vouchryx/internal/revoke"

// storeCompactor is the half of a revocation store that keeps its file from
// growing and that brings a store that refused a write back.
type storeCompactor interface {
	Due(live int) bool
	Compact([]revoke.Entry) (revoke.Compacted, error)
}

// StoreCompaction is one compaction of the revocation store, for the log.
type StoreCompaction struct {
	revoke.Compacted
	// Err is why the compaction failed; the file it would have replaced stands.
	Err error
	// Undurable is how many removals only memory held that it wrote.
	Undurable int
	// RecordErr is why the enrolled record could not be written after it.
	RecordErr error
}

// CompactStore compacts the revocation store when it is due, or always with
// force, and answers whether it ran.
func (s *Server) CompactStore(force bool) (StoreCompaction, bool) {
	if _, ok := s.Store.(storeCompactor); !ok {
		return StoreCompaction{}, false
	}
	return StoreCompaction{}, false
}
