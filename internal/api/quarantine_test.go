package api

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/agent-stack-go/v2/event"
	"github.com/TAIPANBOX/vouchryx/internal/agents"
)

// Invariant 35 at the server: an agent removed from the registry loses every
// token it already holds, through the revocation list the doors poll. Measured
// on stack-k8s on 2026-12-10: after an agent's line was removed, new tokens
// stopped within about 43 seconds, and a token issued before kept working
// until it expired (14 of 14 calls answered 200, earlier 50 of 50 over 165 s).

// gatewaySees is what an enforcement point does with this service's public
// list: the agent-stack-go consumer, fed the body GET /v1/revocations serves.
func gatewaySees(t *testing.T, a *agentStand, jti, sub string, iat int64) bool {
	t.Helper()
	snap, err := delegation.ParseSnapshot(publicList(t, a.stand))
	if err != nil {
		t.Fatalf("the public list does not parse as a snapshot: %v", err)
	}
	revs := delegation.NewRevocations(time.Minute, delegation.FailClosed)
	if err := revs.Install(snap, a.srv.now()); err != nil {
		t.Fatal(err)
	}
	return revs.Check(jti, sub, iat, a.srv.now()).Revoked
}

// issuedTo issues a token to the triage agent and returns its jti, sub and iat.
func (a *agentStand) issuedTo(t *testing.T, jti string) (string, string, int64) {
	t.Helper()
	w, body := a.issue(t, a.triageAsks(t, jti))
	if w.Code != http.StatusOK {
		t.Fatalf("the triage agent got %d: %s", w.Code, w.Body)
	}
	_, c := jwsParts(t, mustToken(t, body))
	iat, _ := c["iat"].(float64)
	return c["jti"].(string), c["sub"].(string), int64(iat)
}

func withoutTriage(t *testing.T) *agents.Registry {
	t.Helper()
	next, err := agents.ParseRegistry(worker + "|agents|default|workload:" + clusterIss + "#" + clusterSA)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func TestAnAgentRemovedFromTheRegistryHasEveryLiveTokenRevoked(t *testing.T) {
	a := wallAgentStand(t)
	jti, sub, iat := a.issuedTo(t, "before-removal")
	if sub != triage {
		t.Fatalf("control: the token names %q", sub)
	}
	if gatewaySees(t, a, jti, sub, iat) {
		t.Fatal("control: the token was revoked before the agent was removed")
	}

	a.srv.Cfg.Agents.Replace(withoutTriage(t)) // what config.Config.RereadAgents does
	got := a.srv.RevokeRemovedAgents([]string{triage})

	if len(got.Revoked) != 1 || got.Revoked[0] != triage || len(got.Failed) != 0 {
		t.Fatalf("the removal was not revoked: %+v", got)
	}
	if !gatewaySees(t, a, jti, sub, iat) {
		t.Fatal("a token the removed agent held is not refused by a door reading the public list")
	}
	if _, ok := a.srv.Revs.RevokedAny(jti, []string{sub}, iat, a.srv.now()); !ok {
		t.Fatal("the exchange door's own list does not refuse the removed agent's token")
	}
	if w, _ := a.issue(t, a.triageAsks(t, "after-removal")); w.Code != http.StatusUnauthorized {
		t.Fatalf("the removed agent got %d for a new token", w.Code)
	}
	// The agent still enrolled is untouched: a removal names one subject.
	if gatewaySees(t, a, "worker-jti", worker, iat) {
		t.Fatal("removing one agent revoked another agent's tokens")
	}
	// The public list says what is revoked and never who or why (invariant 21).
	if body := string(publicList(t, a.stand)); strings.Contains(body, "actor") || strings.Contains(body, "removed") {
		t.Fatalf("the public list carries the audit half: %s", body)
	}
}

// Invariant 6: the revocation names an actor and a reason, on the list, on the
// store and on the record.
func TestARemovalRevocationCarriesAnActorAndAReasonToTheStoreAndTheRecord(t *testing.T) {
	a := wallAgentStand(t)
	st := &recordingStore{}
	a.srv.Store = st
	events := filepath.Join(t.TempDir(), "events.ndjson")
	ew, err := event.NewWriter(events)
	if err != nil {
		t.Fatal(err)
	}
	a.srv.Events = ew

	got := a.srv.RevokeRemovedAgents([]string{triage})
	_ = ew.Close()
	if !got.Durable {
		t.Fatalf("a removal written to a working store is not durable: %+v", got)
	}
	if len(st.got) != 1 {
		t.Fatalf("the store took %d entries, want 1", len(st.got))
	}
	e := st.got[0]
	if e.Subject != triage || e.JTI != "" || e.Ban || e.Actor == "" || e.Reason == "" {
		t.Fatalf("the stored entry is %+v, want a subject revocation of the triage agent with an actor and a reason", e)
	}
	if e.IssuedBefore != a.srv.now().Unix() {
		t.Fatalf("issued_before = %d, want the moment of the removal %d", e.IssuedBefore, a.srv.now().Unix())
	}
	if e.Expires < a.srv.now().Add(5*time.Minute).Unix() {
		t.Fatalf("the entry expires at %d, before the last agent token it could match", e.Expires)
	}

	f, err := os.Open(events)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var seen bool
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev struct {
			Type    string         `json:"type"`
			AgentID string         `json:"agent_id"`
			Data    map[string]any `json:"data"`
		}
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Type == "delegation_revoked" && ev.AgentID == triage {
			seen = true
			if ev.Data["actor"] == "" || ev.Data["reason"] == "" || ev.Data["durable"] != true {
				t.Fatalf("the record of the removal is %v", ev.Data)
			}
		}
	}
	if !seen {
		t.Fatal("the removal reached no record")
	}
}

// A revocation the disk refused is still in force in this process, and the
// result says it is not durable, so the log can say a restart forgets it.
func TestARemovalTheDiskRefusedStaysInForceAndSaysSo(t *testing.T) {
	a := wallAgentStand(t)
	jti, sub, iat := a.issuedTo(t, "before-removal")
	a.srv.Store = &failingStore{}
	a.srv.Cfg.Agents.Replace(withoutTriage(t))
	got := a.srv.RevokeRemovedAgents([]string{triage})
	if got.Durable || got.StoreErr == nil {
		t.Fatalf("a refused write was reported durable: %+v", got)
	}
	if !gatewaySees(t, a, jti, sub, iat) {
		t.Fatal("a removal the disk refused was dropped from the list")
	}
}

// Removing every agent is one list like any other: everything every agent held
// is revoked.
func TestRemovingEveryAgentRevokesEveryAgentsTokens(t *testing.T) {
	a := wallAgentStand(t)
	jti, sub, iat := a.issuedTo(t, "before-quarantine")
	none, err := agents.ParseRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	removed := a.srv.Cfg.Agents.Removed(none)
	a.srv.Cfg.Agents.Replace(none)
	got := a.srv.RevokeRemovedAgents(removed)
	if len(got.Revoked) != 2 {
		t.Fatalf("revoked %v, want both agents", got.Revoked)
	}
	if !gatewaySees(t, a, jti, sub, iat) || !gatewaySees(t, a, "worker-jti", worker, iat) {
		t.Fatal("a token of an agent removed with the rest is not refused")
	}
	if w, _ := a.issue(t, a.triageAsks(t, "after-quarantine")); w.Code != http.StatusUnauthorized {
		t.Fatalf("an agent got %d for a new token with no agent enrolled", w.Code)
	}
}

// Revoking is not banning (invariant 7): an agent enrolled again gets a token
// the removal does not cover, once the second of the removal has passed.
func TestAnAgentEnrolledAgainAfterItsRemovalGetsAWorkingToken(t *testing.T) {
	a := wallAgentStand(t)
	held := a.srv.Cfg.Agents
	before, err := agents.ParseRegistry(strings.Join([]string{
		triage + "|agents|default|" + digest(triageKey),
		worker + "|agents|default|workload:" + clusterIss + "#" + clusterSA,
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	held.Replace(withoutTriage(t))
	a.srv.RevokeRemovedAgents([]string{triage})
	held.Replace(before)
	later := a.now.Add(2 * time.Second)
	a.srv.Now = func() time.Time { return later }
	a.now = later
	jti, sub, iat := a.issuedTo(t, "after-reenrolment")
	if gatewaySees(t, a, jti, sub, iat) {
		t.Fatal("a token issued after the agent was enrolled again is revoked: the removal became a ban")
	}
}

func TestRemovingNobodyRevokesNothing(t *testing.T) {
	a := wallAgentStand(t)
	st := &recordingStore{}
	a.srv.Store = st
	got := a.srv.RevokeRemovedAgents(nil)
	if len(got.Revoked) != 0 || len(st.got) != 0 || len(a.srv.Revs.Active(a.srv.now())) != 0 {
		t.Fatalf("removing nobody revoked something: %+v, store %v", got, st.got)
	}
}

// A removal names a party, and a door asks the list about every party of a
// delegation's chain, root first (agent-stack-go delegation.Verify, tokenfuse's
// own consumer): so a delegation issued with the removed agent as its actor is
// refused too, not only the agent's own token.
func TestADelegationNamingARemovedAgentInItsChainIsRefusedToo(t *testing.T) {
	s := wallClockStand(t)
	tok := s.firstHop(t, "")
	claims := s.claimsOf(t, tok)
	act := actOf(t, claims)
	chain, err := delegation.Chain(claims["sub"].(string), &act)
	if err != nil {
		t.Fatal(err)
	}
	jti, _ := claims["jti"].(string)
	iat, _ := claims["iat"].(float64)
	refusedByADoor := func() bool {
		snap, err := delegation.ParseSnapshot(publicList(t, s))
		if err != nil {
			t.Fatal(err)
		}
		revs := delegation.NewRevocations(time.Minute, delegation.FailClosed)
		if err := revs.Install(snap, s.srv.now()); err != nil {
			t.Fatal(err)
		}
		asks := revs.Hook(s.srv.now(), nil)
		for _, party := range chain { // what delegation.Verify does after the signature
			if asks(jti, party, int64(iat)) {
				return true
			}
		}
		return false
	}
	if strings.Join(chain, ",") != "user://acme/alice,agent://acme/triage" {
		t.Fatalf("control: the chain is %v", chain)
	}
	if refusedByADoor() {
		t.Fatal("control: the delegation was refused before its actor was removed")
	}
	s.srv.RevokeRemovedAgents([]string{"agent://acme/triage"})
	if !refusedByADoor() {
		t.Fatal("a delegation whose actor was removed from the registry is not refused by a door asking about its chain")
	}
	if _, ok := s.srv.Revs.RevokedAny(jti, chain, int64(iat), s.srv.now()); !ok {
		t.Fatal("the exchange door would hand the delegation on although its actor was removed")
	}
}
