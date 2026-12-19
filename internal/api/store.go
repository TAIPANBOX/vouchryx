package api

import (
	"sync"

	"github.com/TAIPANBOX/vouchryx/internal/audit"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
)

// storeLock is Server.storeMu: held across each (list, store) pair and by a
// compaction for its snapshot and rewrite.
type storeLock struct{ sync.Mutex }

// The revocation store is compacted while the service runs (invariant 17),
// and every write that reaches it is one of a pair: the list and the disk. A
// revocation is list then disk, so a store that refuses the write leaves it in
// force here; a lift is disk then list, so a lift the disk refuses leaves the
// ban standing. A compaction rewrites the file from memory, and one that took
// its snapshot between the two halves of a pair would write the state before
// it: a lift's line replaced by a file that still bans, which the next restart
// reads as a ban the caller was told is lifted, or a revocation appended to the
// file the rename then replaced. So each pair and each compaction hold
// Server.storeMu, and nothing else here writes to the list and the store.
//
// Readers do not hold it: a door polling the list, or an exchange asking it,
// prunes expired entries outside storeMu, at its own clock. So the snapshot
// cannot assume an entry it no longer sees is gone from memory's bans, and
// List.Snapshot decides each standing ban by what memory holds, never by time.

// storeLockChecker is the half of a revocation store that knows whether the
// lock making it this process's own is still in place (invariant 38).
type storeLockChecker interface {
	LockIntact() error
}

// StoreLockErr answers why one process per revocation store is no longer
// enforced (its lock file removed or replaced while this runs), or nil.
func (s *Server) StoreLockErr() error {
	c, ok := s.Store.(storeLockChecker)
	if !ok {
		return nil
	}
	return c.LockIntact()
}

// storeCompactor is the half of a revocation store that keeps its file from
// growing and that brings a store that refused a write back. *revoke.Store
// has it; a store that does not (a test's) is never compacted.
type storeCompactor interface {
	Due(live int) bool
	Compact([]revoke.Entry) (revoke.Compacted, error)
}

// StoreCompaction is one compaction of the revocation store, for the log.
type StoreCompaction struct {
	revoke.Compacted
	// Err is why the compaction failed. Before its rename the old file stands
	// and the store goes on as it was; after it the store refuses writes until
	// the next compaction (revoke.Store.Compact).
	Err error
	// Undurable is how many removals of an agent (invariant 35) only memory
	// held, because the store had refused them, that this compaction wrote.
	Undurable int
	// RecordErr is why the enrolled record could not be written after them;
	// it is written again on the next pass.
	RecordErr error
}

// recordRevocation puts e on the list, then on the store, then a's line in the
// audit journal, as one step against a compaction. listErr is the list's
// refusal, after which nothing was written; storeErr is the store's, after
// which e is in force here and not on disk (invariant 17); auditErr is the
// journal's, after which e is in force and the record of it is not kept
// (invariant 39).
func (s *Server) recordRevocation(e revoke.Entry, a audit.Record) (listErr, storeErr, auditErr error) {
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	if err := s.Revs.Add(e); err != nil {
		return err, nil, nil
	}
	if s.Store != nil {
		storeErr = s.Store.Append(e)
	}
	a.Outcome, a.Durable = audit.Applied, s.Store != nil && storeErr == nil
	return nil, storeErr, s.appendAudit(a)
}

// recordMirror is recordRevocation for a peer's mirror (invariant 37): the
// list takes it through Raise, in place of the earlier mirror it covers, so a
// peer revoking its agent again and again holds one entry here, and the
// journal takes its line in the same step (invariant 39).
func (s *Server) recordMirror(e revoke.Entry, a audit.Record) (listErr, storeErr, auditErr error) {
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	if err := s.Revs.Raise(e); err != nil {
		return err, nil, nil
	}
	if s.Store != nil {
		storeErr = s.Store.Append(e)
	}
	a.Outcome, a.Durable = audit.Applied, s.Store != nil && storeErr == nil
	auditErr = s.appendAudit(a) // the mirror's line
	return nil, storeErr, auditErr
}

// recordLift ends a standing ban: it asks whether the subject is banned and
// whether the journal takes writes, writes the lift to the store, ends the ban
// in memory and records it in the audit journal, all as one step against a
// compaction and against another lift. Asked inside the step, so two lifts of
// one subject at once record one lift and one refusal, and no lift slips past
// a journal that broke while it waited. A lift the store refuses lifts nothing
// (invariant 25); a lift the journal refuses is in force, and Audit says so.
func (s *Server) recordLift(e revoke.Entry, a audit.Record) liftOutcome {
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	if _, banned := s.Revs.Banned([]string{e.Subject}); !banned {
		return liftOutcome{NotBanned: true}
	}
	if err := s.auditBroken(); err != nil {
		return liftOutcome{Journal: err}
	}
	if s.Store != nil {
		if err := s.Store.Append(e); err != nil {
			return liftOutcome{Store: err}
		}
	}
	s.Revs.Lift(e.Subject)
	a.Outcome, a.Durable = audit.Applied, s.Store != nil
	return liftOutcome{Audit: s.appendAudit(a)}
}

// liftOutcome is what recordLift did. Only Audit leaves the lift in force.
type liftOutcome struct {
	// NotBanned: the subject has no standing ban; nothing was written.
	NotBanned bool
	// Journal: the journal was already broken; nothing was written, because a
	// lift gives an authority back and one with no record is the action the
	// journal exists to keep (invariant 39).
	Journal error
	// Store: the store refused the lift, which lifted nothing.
	Store error
	// Audit: the lift is in force and its record is not kept.
	Audit error
}

// CompactStore compacts the revocation store when it is due (revoke.Store.Due),
// or always with force, and answers whether it ran. The file is rewritten
// from what memory holds (revoke.List.Snapshot), so it holds every entry the
// list holds, the ones the disk had refused included: a store that refused a
// write takes writes again once a compaction succeeds, and the removals of an
// agent it had refused leave the enrolled record's pending list, because a
// restart no longer forgets them.
func (s *Server) CompactStore(force bool) (StoreCompaction, bool) {
	c, ok := s.Store.(storeCompactor)
	if !ok {
		return StoreCompaction{}, false
	}
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	snapshot := s.Revs.Snapshot(s.now())
	if !force && !c.Due(len(snapshot)) {
		return StoreCompaction{}, false
	}
	got, err := c.Compact(snapshot)
	out := StoreCompaction{Compacted: got, Err: err}
	if err != nil {
		return out, true
	}
	s.removals.mu.Lock()
	out.Undurable = len(s.removals.undurable)
	if out.Undurable > 0 {
		s.removals.undurable = nil
		s.removals.recordStale = true
	}
	s.removals.mu.Unlock()
	if out.Undurable > 0 {
		out.RecordErr = s.RecordEnrolled()
	}
	return out, true
}
