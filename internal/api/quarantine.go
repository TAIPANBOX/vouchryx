package api

import (
	"sort"
	"sync"
	"time"

	"github.com/TAIPANBOX/vouchryx/internal/audit"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
)

// RemovalActor and RemovalReason are the audit half (invariant 6) of the
// revocation a removal writes, named after the configuration the agents come
// from (config.Config.AgentsSource): who acted is this service on reading it,
// and the operator who edited it is in that configuration's own history.
func RemovalActor(source string) string { return "vouchryx:" + source }

// RemovalReason: see RemovalActor.
func RemovalReason(source string) string { return "the agent was removed from " + source }

// AgentsReload is one pass over the agents file, with what the server did
// about the agents it removed (invariant 35).
type AgentsReload struct {
	config.AgentReload
	// Source names the configuration the agents come from, for the log.
	Source string
	// Revoked names the removed agents whose tokens the list now refuses.
	Revoked []string
	// Failed is a removed agent the list could not take, with why: it is no
	// longer enrolled, so it gets no new token, and the removal stays pending
	// and is tried again on every pass (Pending) until the list takes it.
	Failed map[string]error
	// Pending names every removal still waiting for the list, after this pass.
	Pending []string
	// Expired names pending removals given up because every token they could
	// match has expired, so there is nothing left to revoke.
	Expired []string
	// Durable is true when every revocation reached the store. False with no
	// store (a restart forgets) or when a write failed (StoreErr says why).
	Durable  bool
	StoreErr error
	// RecordErr is why the enrolled record (EnrolledPath) could not be written;
	// it is written again on the next pass.
	RecordErr error
	// AuditErr is why a removal's line could not be written to the audit
	// journal (invariant 39). The removal is in force either way.
	AuditErr error
}

// noteworthy is true when the pass did something the log must say.
func (r AgentsReload) noteworthy() bool {
	return len(r.Revoked) > 0 || len(r.Failed) > 0 || len(r.Expired) > 0 || r.RecordErr != nil
}

// removals is the server's memory of removals the list has not taken yet, and
// of whether the enrolled record is behind. Its zero value is ready.
type removals struct {
	mu sync.Mutex
	// pending maps a removed agent the list refused to the moment it was
	// removed; it is tried again on every pass.
	pending map[string]time.Time
	// undurable maps a removed agent the list took and the store did not to
	// the moment it was removed. It is in force in this process and forgotten
	// by a restart, so the enrolled record keeps it pending and the next start
	// revokes it again. It is not appended again here: a store that refused
	// one write refuses every later one until a compaction succeeds, and that
	// compaction writes it from memory and empties this map (CompactStore,
	// invariant 17).
	undurable map[string]time.Time
	// recordStale is true when the enrolled record is behind this memory: after
	// a failed write, or once a removal only the store missed has aged out.
	recordStale bool
}

// ReloadAgents reads the agents file again (config.Config.RereadAgents,
// invariant 33) and revokes every token an agent it removed still holds
// (invariant 35), then retries any removal the list refused before, and keeps
// the enrolled record current. This is the only way the agents file is read
// again: a reload that skipped the revocation would leave a removed agent's
// tokens working at every door until they expire, which is what stack-k8s
// measured on 2026-12-10 (scripts/agents-have-one-reading.sh holds it).
func (s *Server) ReloadAgents() (AgentsReload, bool) {
	r, ok := s.Cfg.RereadAgents()
	// A reread that failed removed nobody (r.Removed is empty then); said here
	// rather than left for a reader to work out.
	var out AgentsReload
	if r.Err == nil {
		out = s.RevokeRemovedAgents(r.Removed)
	} else {
		out = AgentsReload{Durable: s.Store != nil}
	}
	retry := s.RetryPendingRemovals()
	out.Revoked = append(out.Revoked, retry.Revoked...)
	for id, err := range retry.Failed {
		if out.Failed == nil {
			out.Failed = map[string]error{}
		}
		out.Failed[id] = err
	}
	out.Expired = retry.Expired
	out.Pending = s.PendingRemovals()
	mergeStore(&out, retry)
	if r.Changed || len(retry.Revoked) > 0 || len(retry.Expired) > 0 || s.recordStale() {
		out.RecordErr = s.RecordEnrolled()
	}
	out.AgentReload = r
	out.Source = s.Cfg.AgentsSource()
	return out, ok || out.noteworthy()
}

// RevokeRemovedAgents puts a subject revocation on the list for each agent
// removed from the registry, as of now: every token naming it, issued at or
// before this second, is refused by every door that polls the list and by the
// exchange door here (invariant 14), and a token issued after it is enrolled
// again is not (invariant 7). Each entry outlives the longest token it could
// match, the same MaxTTL a revocation with no expiry gets. In force before it
// is written, so a store that refuses the write leaves it in force here and
// says so, the same order a POST /v1/revoke takes (invariant 17). A removal the
// list refuses (it is full) is kept pending and tried again on every pass.
func (s *Server) RevokeRemovedAgents(removed []string) AgentsReload {
	out := AgentsReload{Durable: s.Store != nil}
	now := s.now()
	for _, id := range removed {
		if err := s.revokeRemoved(id, now, &out); err != nil {
			s.keepPending(id, now)
		}
	}
	return out
}

// mergeStore carries a later pass's store failure into out.
func mergeStore(out *AgentsReload, later AgentsReload) {
	if later.StoreErr != nil && out.StoreErr == nil {
		out.StoreErr = later.StoreErr
	}
	if !later.Durable {
		out.Durable = false
	}
	if later.AuditErr != nil && out.AuditErr == nil {
		out.AuditErr = later.AuditErr
	}
}

// keepLater sets m[id] to at unless it already holds a later moment.
func keepLater(m *map[string]time.Time, id string, at time.Time) {
	if *m == nil {
		*m = map[string]time.Time{}
	}
	if held, ok := (*m)[id]; !ok || at.After(held) {
		(*m)[id] = at
	}
}

// keepPending remembers a removal the list refused, as of the moment of the
// removal. An agent removed again while an earlier removal is still pending
// keeps the LATER moment: a subject revocation covers every token issued at or
// before it, so the later moment covers the earlier one as well, and keeping
// the earlier would leave a token given between the two (the agent was
// enrolled again in between) working.
func (s *Server) keepPending(id string, at time.Time) {
	s.removals.mu.Lock()
	defer s.removals.mu.Unlock()
	keepLater(&s.removals.pending, id, at)
}

// RetryPendingRemovals tries every pending removal again, AS OF THE MOMENT IT
// WAS REMOVED, never as of now: an agent enrolled again since still loses the
// tokens it held before its removal, and keeps the ones it was given after it
// came back (invariant 7). One older than MaxTTL is given up, because no token
// it could match is still valid.
func (s *Server) RetryPendingRemovals() AgentsReload {
	out := AgentsReload{Durable: s.Store != nil}
	now := s.now()
	for _, id := range s.PendingRemovals() {
		s.removals.mu.Lock()
		since := s.removals.pending[id]
		s.removals.mu.Unlock()
		if now.Sub(since) >= config.MaxTTL {
			s.dropPending(id)
			out.Expired = append(out.Expired, id)
			continue
		}
		if s.revokeRemoved(id, since, &out) == nil {
			s.dropPending(id)
		}
	}
	// A removal only the store missed has nothing left to record once every
	// token it could match has expired; the record is then behind, so the next
	// pass writes it rather than leaving a start to give the removal up again.
	s.removals.mu.Lock()
	for id, at := range s.removals.undurable {
		if now.Sub(at) >= config.MaxTTL {
			delete(s.removals.undurable, id)
			s.removals.recordStale = true
		}
	}
	s.removals.mu.Unlock()
	return out
}

// PendingRemovals names, sorted, the removals the list has not taken yet.
func (s *Server) PendingRemovals() []string {
	s.removals.mu.Lock()
	defer s.removals.mu.Unlock()
	var out []string
	for id := range s.removals.pending {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (s *Server) dropPending(id string) {
	s.removals.mu.Lock()
	defer s.removals.mu.Unlock()
	delete(s.removals.pending, id)
}

// removalPending names the first of parties whose removal the list has not
// taken yet (it was full) and that the token naming them, issued at iat, must
// not get past: every token while the agent is not enrolled, and one issued at
// or before the removal once it is enrolled again, the at-or-before rule the
// list's own entry will apply (invariant 7). The list does not refuse such a
// party yet, and a delegation minted for it now would be dated after the
// removal, which the retry, dated at the removal, would never cover. So the
// exchange door and Cross App Access refuse it themselves until the list takes
// it (invariant 35). The agent grant needs no such check: an agent that is not
// enrolled does not authenticate there, and one enrolled again is issued a
// token dated after its removal.
//
// A peer's mirror the list has not taken yet (invariant 37) is the same shape
// and is asked here too, with its own reason: the agent stays enrolled, so
// only a token issued at or before the mirror's moment is refused.
func (s *Server) removalPending(parties []string, iat int64) (string, string, bool) {
	s.removals.mu.Lock()
	for _, id := range parties {
		at, pending := s.removals.pending[id]
		if !pending {
			continue
		}
		if !s.Cfg.Agents.Enrolled(id) || iat <= at.Unix() {
			s.removals.mu.Unlock()
			return id, "removal_pending", true
		}
	}
	s.removals.mu.Unlock()
	if id, ok := s.mirrorPending(parties, iat); ok {
		return id, "mirror_pending", true
	}
	return "", "", false
}

func (s *Server) recordStale() bool {
	s.removals.mu.Lock()
	defer s.removals.mu.Unlock()
	return s.removals.recordStale
}

// revokeRemoved writes one removal's revocation as of the moment at which the
// agent was removed: the list, then the store, then the audit journal
// (invariant 39), then the record. It returns the list's refusal, the one
// failure that leaves the agent's tokens working.
func (s *Server) revokeRemoved(id string, at time.Time, out *AgentsReload) error {
	// The list, the store and the record of a store-refused removal are one
	// step against a compaction (internal/api/store.go): a compaction between
	// them would make durable a removal this still records as undurable, or
	// forget one it has just recorded.
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	src := s.Cfg.AgentsSource()
	e := revoke.Entry{
		Subject:      id,
		IssuedBefore: at.Unix(),
		Expires:      at.Add(config.MaxTTL).Unix(),
		Actor:        RemovalActor(src),
		Reason:       RemovalReason(src),
	}
	if err := s.Revs.Add(e); err != nil {
		if out.Failed == nil {
			out.Failed = map[string]error{}
		}
		out.Failed[id] = err
		return err
	}
	out.Revoked = append(out.Revoked, id)
	durable := s.Store != nil
	if s.Store != nil {
		if err := s.Store.Append(e); err != nil {
			durable, out.Durable = false, false
			if out.StoreErr == nil {
				out.StoreErr = err
			}
			s.removals.mu.Lock()
			keepLater(&s.removals.undurable, id, at)
			s.removals.mu.Unlock()
		}
	}
	if err := s.appendAudit(audit.Record{
		Action: audit.ActionAgentRemoved, Outcome: audit.Applied, Subject: id, Actor: e.Actor,
		Reason: e.Reason, IssuedBefore: e.IssuedBefore, Expires: e.Expires, Durable: durable,
	}); err != nil && out.AuditErr == nil {
		out.AuditErr = err
	}
	s.emit("delegation_revoked", id, nil, map[string]any{
		"jti":        "",
		"subject":    id,
		"actor":      e.Actor,
		"reason":     e.Reason,
		"expires":    e.Expires,
		"revoked_by": "agents_file",
		"durable":    durable,
		"ban":        false,
	})
	return nil
}

// ReconcileEnrolled runs once at start, before the service answers: it reads
// the enrolled record, revokes every agent the record names that the
// configuration no longer enrols (an agent removed while the service was down
// or across the restart), and records who is enrolled now. With no record yet
// it revokes nobody. A record it cannot read, or cannot write afterwards,
// refuses the start. A pending moment later than now (a clock that stepped
// back, or a hand-edited record) is taken as now: it cannot be allowed to
// refuse tokens the agent is given after this start. A no-op when
// EnrolledPath is unset, which is a service with no revocation store: there a
// restart forgets every revocation anyway.
func (s *Server) ReconcileEnrolled() (AgentsReload, error) {
	if s.EnrolledPath == "" {
		return AgentsReload{}, nil
	}
	if _, err := revoke.SweepEnrolledTemps(s.EnrolledPath); err != nil {
		return AgentsReload{}, err
	}
	prev, found, err := revoke.LoadEnrolled(s.EnrolledPath)
	if err != nil {
		return AgentsReload{}, err
	}
	start := s.now()
	var removed []string
	if found {
		now := map[string]bool{}
		for _, id := range s.Cfg.Agents.IDs() {
			now[id] = true
		}
		for _, id := range prev.Enrolled {
			if !now[id] {
				removed = append(removed, id)
			}
		}
		// Removals the list had not taken before the stop, each as of its own
		// moment, whether or not the agent is enrolled again.
		for id, at := range prev.Pending {
			moment := time.Unix(at, 0)
			if moment.After(start) {
				moment = start
			}
			s.keepPending(id, moment)
		}
	}
	out := s.RevokeRemovedAgents(removed)
	retry := s.RetryPendingRemovals()
	out.Revoked = append(out.Revoked, retry.Revoked...)
	for id, err := range retry.Failed {
		if out.Failed == nil {
			out.Failed = map[string]error{}
		}
		out.Failed[id] = err
	}
	out.Expired = retry.Expired
	out.Pending = s.PendingRemovals()
	out.Source = s.Cfg.AgentsSource()
	mergeStore(&out, retry)
	if err := s.RecordEnrolled(); err != nil {
		return out, err
	}
	return out, nil
}

// RecordEnrolled writes the enrolled record: every agent enrolled now, and
// every removal still pending with its moment, so a restart before a pending
// removal is taken tries it again, as of that moment, rather than forgetting it.
// A removal the list took and the store refused is pending for the record too:
// the restart that forgets the list's entry revokes it again.
func (s *Server) RecordEnrolled() error {
	if s.EnrolledPath == "" {
		return nil
	}
	rec := revoke.EnrolledRecord{Enrolled: s.Cfg.Agents.IDs()}
	s.removals.mu.Lock()
	moments := map[string]time.Time{}
	for id, at := range s.removals.pending {
		keepLater(&moments, id, at)
	}
	for id, at := range s.removals.undurable {
		keepLater(&moments, id, at)
	}
	s.removals.mu.Unlock()
	for id, at := range moments {
		if rec.Pending == nil {
			rec.Pending = map[string]int64{}
		}
		rec.Pending[id] = at.Unix()
	}
	err := revoke.SaveEnrolled(s.EnrolledPath, rec)
	s.removals.mu.Lock()
	s.removals.recordStale = err != nil
	s.removals.mu.Unlock()
	return err
}
