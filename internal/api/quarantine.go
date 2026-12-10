package api

import (
	"github.com/TAIPANBOX/vouchryx/internal/config"
)

// Scaffold for the red run of #94: the types and names, none of the rules.

const (
	RemovalActor  = "vouchryx:" + config.AgentsFileVar
	RemovalReason = "the agent was removed from the agents file"
)

type AgentsReload struct {
	config.AgentReload
	Revoked   []string
	Failed    map[string]error
	Pending   []string
	Expired   []string
	Durable   bool
	StoreErr  error
	RecordErr error
}

func (s *Server) ReloadAgents() (AgentsReload, bool) {
	r, ok := s.Cfg.ReloadAgents()
	return AgentsReload{AgentReload: r}, ok
}

func (s *Server) RevokeRemovedAgents(removed []string) AgentsReload { return AgentsReload{} }

func (s *Server) RetryPendingRemovals() AgentsReload { return AgentsReload{} }

func (s *Server) PendingRemovals() []string { return nil }

func (s *Server) ReconcileEnrolled() (AgentsReload, error) { return AgentsReload{}, nil }

func (s *Server) RecordEnrolled() error { return nil }
