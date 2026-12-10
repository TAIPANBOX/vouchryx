package api

import (
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
)

// RemovalActor and RemovalReason are the audit half (invariant 6) of the
// revocation a removal from the agents file writes: who acted is this service
// on reading the file, and the operator who edited the file is in that file's
// own history.
const (
	RemovalActor  = "vouchryx:" + config.AgentsFileVar
	RemovalReason = "the agent was removed from the agents file"
)

// AgentsReload is one pass over the agents file, with what the server did
// about the agents it removed (invariant 35).
type AgentsReload struct {
	config.AgentReload
	// Revoked names the removed agents whose tokens the list now refuses.
	Revoked []string
	// Failed is a removed agent the list could not take, with why: it is no
	// longer enrolled, so it gets no new token, but what it holds lives out
	// its expiry. Only a full list refuses an entry.
	Failed map[string]error
	// Durable is true when every revocation reached the store. False with no
	// store (a restart forgets) or when a write failed (StoreErr says why).
	Durable  bool
	StoreErr error
}

// ReloadAgents reads the agents file again (config.Config.ReloadAgents,
// invariant 33) and revokes every token an agent it removed still holds
// (invariant 35). This is the only way the agents file is read again: a reload
// that skipped the revocation would leave a removed agent's tokens working at
// every door until they expire, which is what stack-k8s measured on
// 2026-12-10 (scripts/agents-have-one-reading.sh holds it).
func (s *Server) ReloadAgents() (AgentsReload, bool) {
	r, ok := s.Cfg.ReloadAgents()
	out := s.RevokeRemovedAgents(r.Removed)
	out.AgentReload = r
	return out, ok
}

// RevokeRemovedAgents puts a subject revocation on the list for each agent
// removed from the registry, as of now: every token naming it, issued at or
// before this second, is refused by every door that polls the list and by the
// exchange door here (invariant 14), and a token issued after it is enrolled
// again is not (invariant 7). Each entry outlives the longest token it could
// match, the same MaxTTL a revocation with no expiry gets. In force before it
// is written, so a store that refuses the write leaves it in force here and
// says so, the same order a POST /v1/revoke takes (invariant 17).
func (s *Server) RevokeRemovedAgents(removed []string) AgentsReload {
	out := AgentsReload{Durable: s.Store != nil}
	if len(removed) == 0 {
		return out
	}
	now := s.now()
	for _, id := range removed {
		e := revoke.Entry{
			Subject:      id,
			IssuedBefore: now.Unix(),
			Expires:      now.Add(config.MaxTTL).Unix(),
			Actor:        RemovalActor,
			Reason:       RemovalReason,
		}
		if err := s.Revs.Add(e); err != nil {
			if out.Failed == nil {
				out.Failed = map[string]error{}
			}
			out.Failed[id] = err
			continue
		}
		out.Revoked = append(out.Revoked, id)
		durable := s.Store != nil
		if s.Store != nil {
			if err := s.Store.Append(e); err != nil {
				durable, out.Durable = false, false
				if out.StoreErr == nil {
					out.StoreErr = err
				}
			}
		}
		s.emit("delegation_revoked", id, nil, map[string]any{
			"jti":        "",
			"subject":    id,
			"actor":      RemovalActor,
			"reason":     RemovalReason,
			"expires":    e.Expires,
			"revoked_by": "agents_file",
			"durable":    durable,
			"ban":        false,
		})
	}
	return out
}
