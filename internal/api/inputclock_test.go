package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Invariant 14's clock rule. A subject revocation covers a token issued AT OR
// BEFORE its moment, and the exchange used to ask the list with the input
// token's OWN `iat`. An identity provider whose clock runs ahead of this one
// mints `iat` in the future, so a revocation made here before that `iat` never
// covered it, nor the delegation exchanged from it: silent, fail open, bounded
// only by the skew. A token cannot have been issued after the instant this
// service reads it, so the list is asked with `min(iat, now)`; and an input
// whose `iat` or `nbf` sits more than the skew the other grants already allow
// (60 s) ahead is refused outright.

// refusedFor asserts an oracle-free invalid_grant whose reason reached the
// operator's log and not the caller.
func refusedFor(t *testing.T, w *httptest.ResponseRecorder, body map[string]any, log *strings.Builder, reason string) {
	t.Helper()
	if w.Code != http.StatusBadRequest || body["access_token"] != nil {
		t.Fatalf("want a refusal for %s, got %d %v", reason, w.Code, body)
	}
	if body["error"] != "invalid_grant" {
		t.Fatalf("the refusal for %s answered %v, want the oracle-free invalid_grant", reason, body["error"])
	}
	if strings.Contains(w.Body.String(), reason) {
		t.Fatalf("the caller was told which check failed: %s", w.Body)
	}
	if !strings.Contains(log.String(), reason) {
		t.Fatalf("the operator's log does not name %s:\n%s", reason, log.String())
	}
}

func TestATokenDatedAheadOfThisClockIsStillCoveredByARevocation(t *testing.T) {
	ahead := func(s *stand) map[string]any { return map[string]any{"iat": s.now.Unix() + 30} }
	t.Run("subject", func(t *testing.T) {
		s := newStand(t)
		if w := s.revoke(t, `{"subject":"user://acme/alice","actor":"user://acme/op","reason":"left"}`, revokeTestKey); w.Code != http.StatusOK {
			t.Fatalf("revoke: %d %s", w.Code, w.Body)
		}
		buf := captureLog(t)
		// Minted by an IdP 30 s ahead, BEFORE the revocation in real time.
		w, b := s.exchange(t, s.input(t, "user://acme/alice", ahead(s)), s.actor(t, "agent://acme/triage", nil), s.proof(t, "ahead-s"))
		refusedFor(t, w, b, buf, "subject_revoked")
	})
	t.Run("actor", func(t *testing.T) {
		s := newStand(t)
		if w := s.revoke(t, `{"subject":"agent://acme/triage","actor":"user://acme/op","reason":"compromised"}`, revokeTestKey); w.Code != http.StatusOK {
			t.Fatalf("revoke: %d %s", w.Code, w.Body)
		}
		buf := captureLog(t)
		w, b := s.exchange(t, s.input(t, "user://acme/alice", nil), s.actor(t, "agent://acme/triage", ahead(s)), s.proof(t, "ahead-a"))
		refusedFor(t, w, b, buf, "actor_revoked")
	})
}

// The control that keeps the bound from being stricter than the other grants:
// a token up to the skew ahead, by `iat` or by `nbf`, exactly at the edge, is
// exchanged when nothing revokes it.
func TestAnInputDatedUpToTheSkewAheadIsStillExchanged(t *testing.T) {
	for _, claim := range []string{"iat", "nbf"} {
		t.Run(claim, func(t *testing.T) {
			s := newStand(t)
			edge := map[string]any{claim: s.now.Unix() + 60}
			w, b := s.exchange(t, s.input(t, "user://acme/alice", edge), s.actor(t, "agent://acme/triage", edge), s.proof(t, "edge-"+claim))
			if w.Code != http.StatusOK {
				t.Fatalf("a token %s exactly 60 s ahead was refused: %d %v", claim, w.Code, b)
			}
		})
	}
}

func TestAnInputTokenFromTheFutureIsRefused(t *testing.T) {
	t.Run("subject", func(t *testing.T) {
		s := newStand(t)
		buf := captureLog(t)
		w, b := s.exchange(t, s.input(t, "user://acme/alice", map[string]any{"iat": s.now.Unix() + 61}),
			s.actor(t, "agent://acme/triage", nil), s.proof(t, "future-s"))
		refusedFor(t, w, b, buf, "subject_not_yet_valid")
	})
	t.Run("actor", func(t *testing.T) {
		s := newStand(t)
		buf := captureLog(t)
		w, b := s.exchange(t, s.input(t, "user://acme/alice", nil),
			s.actor(t, "agent://acme/triage", map[string]any{"iat": s.now.Unix() + 61}), s.proof(t, "future-a"))
		refusedFor(t, w, b, buf, "actor_not_yet_valid")
	})
}

func TestAnInputNotYetValidIsRefused(t *testing.T) {
	for _, nbf := range []struct {
		name  string
		value func(s *stand) any
	}{
		{"ahead", func(s *stand) any { return s.now.Unix() + 61 }},
		// An nbf that is not a NumericDate cannot be honoured, so it is not
		// ignored either: ignoring it is the fail-open direction.
		{"malformed", func(*stand) any { return "soon" }},
	} {
		t.Run("subject-"+nbf.name, func(t *testing.T) {
			s := newStand(t)
			buf := captureLog(t)
			w, b := s.exchange(t, s.input(t, "user://acme/alice", map[string]any{"nbf": nbf.value(s)}),
				s.actor(t, "agent://acme/triage", nil), s.proof(t, "nbf-s-"+nbf.name))
			refusedFor(t, w, b, buf, "subject_not_yet_valid")
		})
		t.Run("actor-"+nbf.name, func(t *testing.T) {
			s := newStand(t)
			buf := captureLog(t)
			w, b := s.exchange(t, s.input(t, "user://acme/alice", nil),
				s.actor(t, "agent://acme/triage", map[string]any{"nbf": nbf.value(s)}), s.proof(t, "nbf-a-"+nbf.name))
			refusedFor(t, w, b, buf, "actor_not_yet_valid")
		})
	}
}

// Cross App Access had the same class: its assertion's `iat` may sit up to the
// skew ahead (internal/xaa.MaxSkew), and the list was asked with that `iat`, so
// a user revoked a few seconds before an IdP running ahead minted the
// assertion still redeemed it.
func TestAnIdJagDatedAheadOfThisClockIsStillCoveredByARevocation(t *testing.T) {
	for _, party := range []string{"user://idp.acme.example/alice", "agent://acme/console"} {
		t.Run(party, func(t *testing.T) {
			s := newXAAStand(t)
			if w := s.revoke(t, `{"subject":"`+party+`","actor":"user://acme/op","reason":"x"}`, revokeTestKey); w.Code != http.StatusOK {
				t.Fatalf("revoke: %d", w.Code)
			}
			buf := captureLog(t)
			w, b := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, map[string]any{"iat": s.now.Unix() + 30}), nil)
			refusedFor(t, w, b, buf, "subject_revoked")
		})
	}
}

func TestAnIdJagNotYetValidIsRefused(t *testing.T) {
	t.Run("ahead", func(t *testing.T) {
		s := newXAAStand(t)
		buf := captureLog(t)
		w, b := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, map[string]any{"nbf": s.now.Unix() + 61}), nil)
		refusedFor(t, w, b, buf, "assertion_not_yet_valid")
	})
	t.Run("malformed", func(t *testing.T) {
		s := newXAAStand(t)
		buf := captureLog(t)
		w, b := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, map[string]any{"nbf": "soon"}), nil)
		refusedFor(t, w, b, buf, "assertion_not_yet_valid")
	})
	t.Run("edge", func(t *testing.T) {
		s := newXAAStand(t)
		w, b := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, map[string]any{"nbf": s.now.Unix() + 60}), nil)
		if w.Code != http.StatusOK {
			t.Fatalf("an assertion with nbf exactly 60 s ahead was refused: %d %v", w.Code, b)
		}
	})
}
