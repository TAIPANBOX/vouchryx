package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/vouchryx/internal/agents"
)

// Invariant 14's clock rule. A subject revocation covers a token issued AT OR
// BEFORE its moment, and the exchange used to ask the list with the input
// token's OWN `iat`. An identity provider whose clock runs ahead of this one
// mints `iat` in the future, so a revocation made here before that `iat` never
// covered it, nor the delegation exchanged from it: silent, fail open, bounded
// only by the skew.
//
// A token cannot have been issued after the instant this service reads it,
// and a token from another issuer may have been issued up to the allowed skew
// (60 s) before the `iat` it carries, because that is the skew this service
// accepts. So a FOREIGN token is asked about as of `min(iat, now) - 60 s`, and
// one of this service's own (its issuer, its clock) as of `min(iat, now)`. An
// input whose `iat` or `nbf` sits more than the skew ahead, or cannot be read
// as a NumericDate, is refused outright.
//
// These tests move the clock between the revocation and the exchange: with a
// clock frozen across both, every revocation and every exchange fall in one
// second, and a rule that held for that second alone passed them.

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

// movingStand is newStand whose server reads s.now on every call, so a test
// moves the clock by assigning it.
func movingStand(t *testing.T) *stand {
	t.Helper()
	s := newStand(t)
	s.srv.Now = func() time.Time { return s.now }
	return s
}

// The identity provider runs 30 s ahead: a token minted one second BEFORE the
// revocation carries an `iat` 29 s after it. Exchanged at once, a second
// later, half a minute later, or well after the skew, it is refused every
// time, because it was issued before the revocation.
func TestATokenDatedAheadOfThisClockIsStillCoveredByARevocation(t *testing.T) {
	for _, party := range []struct{ name, revoked, reason string }{
		{"subject", "user://acme/alice", "subject_revoked"},
		{"actor", "agent://acme/triage", "actor_revoked"},
	} {
		for _, after := range []int64{0, 1, 29, 59, 61} {
			t.Run(party.name+"/"+itoa(int(after))+"s", func(t *testing.T) {
				s := movingStand(t)
				ahead := map[string]any{"iat": s.now.Unix() + 30}
				subject, actor := s.input(t, "user://acme/alice", nil), s.actor(t, "agent://acme/triage", nil)
				if party.name == "subject" {
					subject = s.input(t, "user://acme/alice", ahead)
				} else {
					actor = s.actor(t, "agent://acme/triage", ahead)
				}
				s.now = s.now.Add(time.Second)
				if w := s.revoke(t, `{"subject":"`+party.revoked+`","actor":"user://acme/op","reason":"left"}`, revokeTestKey); w.Code != http.StatusOK {
					t.Fatalf("revoke: %d %s", w.Code, w.Body)
				}
				s.now = s.now.Add(time.Duration(after) * time.Second)
				buf := captureLog(t)
				w, b := s.exchange(t, subject, actor, s.proof(t, "ahead"))
				refusedFor(t, w, b, buf, party.reason)
			})
		}
	}
}

// The price of the rule, decided: a token from another issuer that was minted
// within the skew AFTER a subject revocation is refused too, because nothing
// here can tell it from one minted before the revocation by an issuer running
// ahead. One minted after the skew is exchanged (invariant 7).
func TestAForeignTokenIssuedWithinTheSkewAfterARevocationIsRefused(t *testing.T) {
	for _, party := range []struct{ name, revoked, reason string }{
		{"subject", "user://acme/alice", "subject_revoked"},
		{"actor", "agent://acme/triage", "actor_revoked"},
	} {
		t.Run(party.name, func(t *testing.T) {
			s := movingStand(t)
			if w := s.revoke(t, `{"subject":"`+party.revoked+`","actor":"user://acme/op","reason":"reissue"}`, revokeTestKey); w.Code != http.StatusOK {
				t.Fatalf("revoke: %d %s", w.Code, w.Body)
			}
			revokedAt := s.now
			s.now = revokedAt.Add(60 * time.Second)
			buf := captureLog(t)
			w, b := s.exchange(t, s.input(t, "user://acme/alice", nil), s.actor(t, "agent://acme/triage", nil), s.proof(t, "within"))
			refusedFor(t, w, b, buf, party.reason)

			// The same within the skew when the issuer runs 50 s ahead: minted 15 s
			// after the revocation, dated 65 s after it, asked about as of 15 s
			// after it less the skew.
			s.now = revokedAt.Add(15 * time.Second)
			ahead := map[string]any{"iat": revokedAt.Unix() + 65}
			subject, actor := s.input(t, "user://acme/alice", nil), s.actor(t, "agent://acme/triage", nil)
			if party.name == "subject" {
				subject = s.input(t, "user://acme/alice", ahead)
			} else {
				actor = s.actor(t, "agent://acme/triage", ahead)
			}
			w, b = s.exchange(t, subject, actor, s.proof(t, "within-ahead"))
			refusedFor(t, w, b, buf, party.reason)

			s.now = revokedAt.Add(61 * time.Second)
			w, b = s.exchange(t, s.input(t, "user://acme/alice", nil), s.actor(t, "agent://acme/triage", nil), s.proof(t, "after"))
			if w.Code != http.StatusOK {
				t.Fatalf("a token minted past the skew after the revocation was refused: %d %v", w.Code, b)
			}
		})
	}
}

// This service's own tokens carry its own clock, so the skew is not taken off
// them: an agent revoked and given a fresh credential a second later gets a
// delegation at once (invariant 7, unchanged for this issuer).
func TestAnOwnTokenIssuedAfterARevocationIsExchangedAtOnce(t *testing.T) {
	a := newAgentStand(t)
	a.trustSelf()
	a.srv.Now = func() time.Time { return a.now }
	if w := a.revoke(t, `{"subject":"`+triage+`","actor":"user://acme.example/op","reason":"rotate"}`, revokeTestKey); w.Code != http.StatusOK {
		t.Fatalf("revoke: %d", w.Code)
	}
	a.now = a.now.Add(time.Second)
	actor := a.ownAgentToken(t, "own-1")
	w, body := a.exchange(t, a.input(t, "user://acme.example/alice", map[string]any{"iat": a.now.Unix() - 120}), actor, a.proof(t, "own-2"))
	if w.Code != http.StatusOK {
		t.Fatalf("an agent's own credential issued after its revocation was refused: %d %v", w.Code, body)
	}
}

// The pending removals (invariant 35) are asked the same way. A token minted
// before the removal by an identity provider 30 s ahead is refused long after,
// while the list has not taken the removal.
func TestAPendingRemovalIsAskedAboutWithTheClampedIat(t *testing.T) {
	s := movingStand(t)
	reg, err := agents.ParseRegistry("agent://acme/triage|agents|default|" + digest("triage-key-0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	s.srv.Cfg.Agents = reg
	held := s.actor(t, "agent://acme/triage", map[string]any{"iat": s.now.Unix() + 30})
	s.now = s.now.Add(time.Second)
	fillList(t, s.srv)
	if got := s.srv.RevokeRemovedAgents([]string{"agent://acme/triage"}); len(got.Failed) != 1 {
		t.Fatalf("control: the full list took the removal: %+v", got)
	}
	s.now = s.now.Add(100 * time.Second)
	buf := captureLog(t)
	w, b := s.exchange(t, s.input(t, "user://acme/alice", nil), held, s.proof(t, "pending-ahead"))
	refusedFor(t, w, b, buf, "removal_pending")
}

// The exchange judges its inputs at its one reading of the clock. A subject
// token expiring one second after that reading is still good, however many
// times a ticking clock would have moved on since.
func TestAnInputIsJudgedAtTheExchangesOneReadingOfTheClock(t *testing.T) {
	s := newStand(t)
	base := s.now
	subject := s.input(t, "user://acme/alice", map[string]any{"exp": base.Unix() + 1})
	actor := s.actor(t, "agent://acme/triage", nil)
	proof := s.proof(t, "one-reading")
	s.srv.Now = tickingClock(base)
	if w, b := s.exchange(t, subject, actor, proof); w.Code != http.StatusOK {
		t.Fatalf("an input still valid at the exchange's reading of the clock was refused: %d %v", w.Code, b)
	}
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

// hostileDates are values a NumericDate must not be read as, each of which
// once slipped past the 60 s bound: the conversion to a time wrapped negative
// for the huge ones, and a string was read as the epoch.
var hostileDates = map[string]any{
	"just under int64": float64(9223372036854774784),
	"past int64":       9.3e18,
	"1e300":            1e300,
	"a string":         "soon",
	"negative":         float64(-1),
}

func TestAnInputTokenFromTheFutureIsRefused(t *testing.T) {
	values := map[string]func(s *stand) any{"61s ahead": func(s *stand) any { return s.now.Unix() + 61 }}
	for name, v := range hostileDates {
		values[name] = func(*stand) any { return v }
	}
	for name, iat := range values {
		t.Run("subject/"+name, func(t *testing.T) {
			s := newStand(t)
			buf := captureLog(t)
			w, b := s.exchange(t, s.input(t, "user://acme/alice", map[string]any{"iat": iat(s)}),
				s.actor(t, "agent://acme/triage", nil), s.proof(t, "future-s"))
			refusedFor(t, w, b, buf, "subject_not_yet_valid")
		})
		t.Run("actor/"+name, func(t *testing.T) {
			s := newStand(t)
			buf := captureLog(t)
			w, b := s.exchange(t, s.input(t, "user://acme/alice", nil),
				s.actor(t, "agent://acme/triage", map[string]any{"iat": iat(s)}), s.proof(t, "future-a"))
			refusedFor(t, w, b, buf, "actor_not_yet_valid")
		})
	}
}

func TestAnInputNotYetValidIsRefused(t *testing.T) {
	values := map[string]func(s *stand) any{
		"61s ahead": func(s *stand) any { return s.now.Unix() + 61 },
		// A null nbf is present and is not a NumericDate.
		"null": func(*stand) any { return "null-marker" },
	}
	for name, v := range hostileDates {
		values[name] = func(*stand) any { return v }
	}
	for name, nbf := range values {
		t.Run("subject/"+name, func(t *testing.T) {
			s := newStand(t)
			buf := captureLog(t)
			w, b := s.exchange(t, s.input(t, "user://acme/alice", map[string]any{"nbf": nbfValue(nbf(s))}),
				s.actor(t, "agent://acme/triage", nil), s.proof(t, "nbf-s"))
			refusedFor(t, w, b, buf, "subject_not_yet_valid")
		})
		t.Run("actor/"+name, func(t *testing.T) {
			s := newStand(t)
			buf := captureLog(t)
			w, b := s.exchange(t, s.input(t, "user://acme/alice", nil),
				s.actor(t, "agent://acme/triage", map[string]any{"nbf": nbfValue(nbf(s))}), s.proof(t, "nbf-a"))
			refusedFor(t, w, b, buf, "actor_not_yet_valid")
		})
	}
}

// nbfValue turns the null marker into a JSON null; `input`'s own convention
// deletes a claim given as nil, so a null has to be spelled another way.
func nbfValue(v any) any {
	if v == "null-marker" {
		return jsonNull{}
	}
	return v
}

type jsonNull struct{}

func (jsonNull) MarshalJSON() ([]byte, error) { return []byte("null"), nil }

// Cross App Access had the same class: its assertion's `iat` may sit up to the
// skew ahead (internal/xaa.MaxSkew), and the list was asked with that `iat`, so
// a user revoked shortly after an IdP running ahead minted the assertion still
// redeemed it.
func TestAnIdJagDatedAheadOfThisClockIsStillCoveredByARevocation(t *testing.T) {
	for _, party := range []string{"user://idp.acme.example/alice", "agent://acme/console"} {
		for _, after := range []int64{0, 1, 29, 59, 61} {
			t.Run(party+"/"+itoa(int(after))+"s", func(t *testing.T) {
				s := newXAAStand(t)
				s.srv.Now = func() time.Time { return s.now }
				assertion := s.mintIDJAG(t, map[string]any{"iat": s.now.Unix() + 30})
				s.now = s.now.Add(time.Second)
				if w := s.revoke(t, `{"subject":"`+party+`","actor":"user://acme/op","reason":"x"}`, revokeTestKey); w.Code != http.StatusOK {
					t.Fatalf("revoke: %d", w.Code)
				}
				s.now = s.now.Add(time.Duration(after) * time.Second)
				buf := captureLog(t)
				w, b := s.redeemXAA(t, xaaClientID, xaaClientSecret, assertion, nil)
				refusedFor(t, w, b, buf, "subject_revoked")
			})
		}
	}
}

func TestAForeignIdJagIssuedWithinTheSkewAfterARevocationIsRefused(t *testing.T) {
	s := newXAAStand(t)
	s.srv.Now = func() time.Time { return s.now }
	if w := s.revoke(t, `{"subject":"user://idp.acme.example/alice","actor":"user://acme/op","reason":"x"}`, revokeTestKey); w.Code != http.StatusOK {
		t.Fatalf("revoke: %d", w.Code)
	}
	revokedAt := s.now
	s.now = revokedAt.Add(60 * time.Second)
	buf := captureLog(t)
	w, b := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, nil), nil)
	refusedFor(t, w, b, buf, "subject_revoked")
	s.now = revokedAt.Add(61 * time.Second)
	if w, b := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, nil), nil); w.Code != http.StatusOK {
		t.Fatalf("an assertion minted past the skew after the revocation was refused: %d %v", w.Code, b)
	}
}

func TestAnIdJagNotYetValidIsRefused(t *testing.T) {
	t.Run("ahead", func(t *testing.T) {
		s := newXAAStand(t)
		buf := captureLog(t)
		w, b := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, map[string]any{"nbf": s.now.Unix() + 61}), nil)
		refusedFor(t, w, b, buf, "assertion_not_yet_valid")
	})
	for name, v := range hostileDates {
		for _, claim := range []string{"nbf", "iat"} {
			t.Run(claim+"/"+name, func(t *testing.T) {
				s := newXAAStand(t)
				buf := captureLog(t)
				w, b := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, map[string]any{claim: v}), nil)
				refusedFor(t, w, b, buf, "assertion_bad_numeric_date")
			})
		}
	}
	t.Run("edge", func(t *testing.T) {
		s := newXAAStand(t)
		w, b := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, map[string]any{"nbf": s.now.Unix() + 60}), nil)
		if w.Code != http.StatusOK {
			t.Fatalf("an assertion with nbf exactly 60 s ahead was refused: %d %v", w.Code, b)
		}
	})
}
