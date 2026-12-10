package api

import (
	"sync"
	"testing"
	"time"
)

// Invariant 35 promises that a removal ends every delegation naming the agent.
// A subject revocation covers a token issued AT OR BEFORE its second, so a door
// must stamp `iat` with the instant it asked the list, never a later one: an
// exchange that passed the check, then read the clock again across a second
// boundary while a removal landed in between, would carry an `iat` past the
// revocation and live its whole TTL. The agent grant and Cross App Access read
// the clock once already; the exchange door did not until the review of #94.

// tickingClock answers one second later on every call, so a handler that reads
// the clock twice is told apart from one that reads it once.
func tickingClock(base time.Time) func() time.Time {
	var mu sync.Mutex
	n := 0
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		t := base.Add(time.Duration(n) * time.Second)
		n++
		return t
	}
}

func TestAnExchangeIsStampedWithTheInstantItAskedTheRevocationList(t *testing.T) {
	s := newStand(t)
	base := s.now
	s.srv.Now = tickingClock(base)
	tok := s.firstHop(t, "")
	iat, _ := s.claimsOf(t, tok)["iat"].(float64)
	if int64(iat) != base.Unix() {
		t.Fatalf("the delegation's iat is %d, %d s after the first reading of the clock (%d): "+
			"a revocation landing between the door's check and its signature is not covered",
			int64(iat), int64(iat)-base.Unix(), base.Unix())
	}
}

// The control: the agent grant already read the clock once, before
// authenticating, which is why an agent's own token never had this window.
func TestAnAgentTokenIsStampedWithTheInstantTheRequestBegan(t *testing.T) {
	a := newAgentStand(t)
	base := a.now
	a.srv.Now = tickingClock(base)
	_, _, iat := a.issuedTo(t, "clock-1")
	if iat != base.Unix() {
		t.Fatalf("the agent token's iat is %d, want the first reading %d", iat, base.Unix())
	}
}
