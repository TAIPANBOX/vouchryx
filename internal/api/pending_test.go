package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/vouchryx/internal/agents"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
)

// While a removal is pending (the list was full), the list does not yet refuse
// the removed agent, so the exchange door refuses it itself: a delegation made
// for it now would be dated after the removal, and the retry, dated at the
// removal, would never cover it (invariant 35).
func TestADelegationIsNotMadeForAnAgentWhoseRemovalIsPending(t *testing.T) {
	s := wallClockStand(t)
	fillList(t, s.srv)
	if got := s.srv.RevokeRemovedAgents([]string{"agent://acme/triage"}); len(got.Failed) != 1 {
		t.Fatalf("control: the full list took the removal: %+v", got)
	}
	w, _ := s.exchange(t, s.input(t, "user://acme/alice", nil), s.actor(t, "agent://acme/triage", nil), s.proof(t, "hop-pending"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Fatalf("a delegation was made for an agent whose removal is pending: %d %s", w.Code, w.Body)
	}
}

// An agent enrolled again while its earlier removal is still pending is an
// agent again for what it is given after the removal, and still refused for
// what it held at it: the list's entry, once taken, will refuse that token, and
// a delegation minted from it now would be dated after the removal.
func TestAnAgentEnrolledAgainWhileItsRemovalIsPendingIsNotRefused(t *testing.T) {
	s := wallClockStand(t)
	reg, err := agents.ParseRegistry("agent://acme/triage|agents|default|" + digest("triage-key-0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	s.srv.Cfg.Agents = reg
	fillList(t, s.srv)
	held := s.actor(t, "agent://acme/triage", nil) // issued in the second of the removal
	if got := s.srv.RevokeRemovedAgents([]string{"agent://acme/triage"}); len(got.Failed) != 1 {
		t.Fatalf("control: the full list took the removal: %+v", got)
	}
	w, _ := s.exchange(t, s.input(t, "user://acme/alice", nil), held, s.proof(t, "hop-old"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("a token the agent held at its pending removal was exchanged after it was enrolled again: %d %s", w.Code, w.Body)
	}
	// The credential is another issuer's, so it is given after the removal
	// only once minted past the skew after it (invariant 14).
	s.now = s.now.Add(61 * time.Second)
	later := s.now
	s.srv.Now = func() time.Time { return later }
	w, _ = s.exchange(t, s.input(t, "user://acme/alice", nil), s.actor(t, "agent://acme/triage", nil), s.proof(t, "hop-back"))
	if w.Code != http.StatusOK {
		t.Fatalf("an agent enrolled again was refused for a token given after its removal: %d %s", w.Code, w.Body)
	}
}

// A delegation that names the agent inside its chain is refused too while the
// removal is pending, when it is handed on.
func TestAHandOffOfADelegationNamingAPendingRemovalIsRefused(t *testing.T) {
	s := newStand(t).selfTrusting()
	tok := s.firstHop(t, "")
	fillList(t, s.srv)
	if got := s.srv.RevokeRemovedAgents([]string{"agent://acme/triage"}); len(got.Failed) != 1 {
		t.Fatalf("control: the full list took the removal: %+v", got)
	}
	w, _ := s.exchange(t, tok, s.boundInput(t, "agent://acme/runbook", key(t), nil), s.proof(t, "hop-2"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("a delegation naming an agent whose removal is pending was handed on: %d %s", w.Code, w.Body)
	}
}

// Cross App Access is the other door that names an agent by a credential this
// service does not hold the registry line for, and refuses the same way.
func TestAnIdJagForAnAgentWhoseRemovalIsPendingIsRefused(t *testing.T) {
	s := newXAAStand(t)
	s.realClock()
	if w, _ := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, nil), nil); w.Code != http.StatusOK {
		t.Fatalf("control: %d %s", w.Code, w.Body)
	}
	fillList(t, s.srv)
	if got := s.srv.RevokeRemovedAgents([]string{"agent://acme/console"}); len(got.Failed) != 1 {
		t.Fatalf("control: the full list took the removal: %+v", got)
	}
	w, body := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, map[string]any{"jti": "while-pending"}), nil)
	if w.Code != http.StatusBadRequest || body["access_token"] != nil {
		t.Fatalf("an agent whose removal is pending redeemed an ID-JAG: %d %v", w.Code, body)
	}
}

// A removal names the configuration the agents came from: the variable here,
// because a stack that feeds the variable reads its revocations too.
func TestARemovalFromTheVariableNamesTheVariable(t *testing.T) {
	a := wallAgentStand(t)
	st := &recordingStore{}
	a.srv.Store = st
	a.srv.RevokeRemovedAgents([]string{triage})
	if len(st.got) != 1 || st.got[0].Actor != "vouchryx:"+config.AgentsVar || !strings.Contains(st.got[0].Reason, config.AgentsVar) {
		t.Fatalf("the removal does not name the variable it came from: %+v", st.got)
	}
	a.srv.EnrolledPath = enrolledFile(t)
	rec, err := a.srv.ReconcileEnrolled()
	if err != nil || rec.Source != config.AgentsVar {
		t.Fatalf("the start's report names %q (%v), want %s", rec.Source, err, config.AgentsVar)
	}
}

// A pending moment later than the start (a clock that stepped back, a record
// edited by hand) is taken as the start: it must not refuse what the agent is
// given afterwards.
func TestAPendingMomentInTheFutureIsTakenAsTheStart(t *testing.T) {
	a := wallAgentStand(t)
	path := filepath.Join(t.TempDir(), "revocations.ndjson.enrolled")
	if err := revoke.SaveEnrolled(path, revoke.EnrolledRecord{
		Enrolled: []string{worker, triage},
		Pending:  map[string]int64{triage: a.now.Add(time.Hour).Unix()},
	}); err != nil {
		t.Fatal(err)
	}
	a.srv.EnrolledPath = path
	if _, err := a.srv.ReconcileEnrolled(); err != nil {
		t.Fatal(err)
	}
	if !gatewaySees(t, a, "held-at-start", triage, a.now.Unix()) {
		t.Fatal("control: a token held at the start is not refused")
	}
	if gatewaySees(t, a, "given-after", triage, a.now.Unix()+1) {
		t.Fatal("a pending moment in the future refuses a token given after the start")
	}
}

// A removal only the store missed is dropped from the record once every token
// it could match has expired, by the next pass, so the next start does not give
// it up again.
func TestAnUndurableRemovalThatAgedOutLeavesTheRecord(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.EnrolledPath = enrolledFile(t, triage, worker)
	a.srv.Store = &failingStore{}
	a.srv.Cfg.Agents.Replace(withoutTriage(t))
	a.srv.RevokeRemovedAgents([]string{triage})
	if err := a.srv.RecordEnrolled(); err != nil {
		t.Fatal(err)
	}
	if held, _, _ := revoke.LoadEnrolled(a.srv.EnrolledPath); held.Pending[triage] == 0 {
		t.Fatalf("control: the store-refused removal is not in the record: %v", held.Pending)
	}
	a.srv.Now = frozenAt(a.now.Add(config.MaxTTL + time.Second).Unix())
	a.srv.ReloadAgents()
	if held, _, _ := revoke.LoadEnrolled(a.srv.EnrolledPath); held.Pending != nil {
		t.Fatalf("a removal that aged out is still in the record: %v", held.Pending)
	}
}

// A record that could not be written is written by the next pass, even one
// that changed nothing.
func TestARecordThatCouldNotBeWrittenIsWrittenByTheNextPass(t *testing.T) {
	a := wallAgentStand(t)
	dir := filepath.Join(t.TempDir(), "later")
	a.srv.EnrolledPath = filepath.Join(dir, "revocations.ndjson.enrolled")
	if err := a.srv.RecordEnrolled(); err == nil {
		t.Fatal("control: the record was written into a directory that does not exist")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, _ := a.srv.ReloadAgents(); got.RecordErr != nil {
		t.Fatal(got.RecordErr)
	}
	if _, found, err := revoke.LoadEnrolled(a.srv.EnrolledPath); !found || err != nil {
		t.Fatalf("the pass after a failed write did not write the record: %v %v", found, err)
	}
}

// A start sweeps the temporaries a crash left beside the record.
func TestTheStartSweepsTemporariesACrashLeft(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.EnrolledPath = enrolledFile(t, triage, worker)
	left := a.srv.EnrolledPath + ".tmp-123456"
	if err := os.WriteFile(left, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.srv.ReconcileEnrolled(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Fatalf("the start left a crashed write's temporary behind: %v", err)
	}
}

// A peer's mirror the full list refused is pending as of its first sight, and
// until the list takes it the exchange door refuses a token the agent held at
// that moment: the list does not refuse it yet, and a delegation minted from it
// now would be dated after the mirror's moment, which the retry never covers
// (invariant 37, the rule invariant 35 gives a removal).
func TestADelegationIsNotMadeFromATokenAPendingMirrorCovers(t *testing.T) {
	s := wallClockStand(t)
	held := s.actor(t, "agent://acme/triage", nil) // issued in the second of the mirror
	s.srv.mirrors.pending = map[string]pendingMirror{"agent://acme/triage": {iss: "https://forge.example", at: s.now}}
	buf := captureLog(t)
	w, _ := s.exchange(t, s.input(t, "user://acme/alice", nil), held, s.proof(t, "hop-mirror-pending"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Fatalf("a delegation was made from a token a pending mirror covers: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(buf.String(), "mirror_pending") {
		t.Fatalf("the refusal does not say a mirror is pending:\n%s", buf)
	}
	// What the agent is given after the mirror's moment is not covered by it
	// (invariant 7); another issuer's token only past the skew (invariant 14).
	s.now = s.now.Add(61 * time.Second)
	later := s.now
	s.srv.Now = func() time.Time { return later }
	w, _ = s.exchange(t, s.input(t, "user://acme/alice", nil), s.actor(t, "agent://acme/triage", nil), s.proof(t, "hop-mirror-after"))
	if w.Code != http.StatusOK {
		t.Fatalf("a token given after the pending mirror's moment was refused: %d %s", w.Code, w.Body)
	}
}

// The same at Cross App Access, for the client's own agent.
func TestAnIdJagForAnAgentWithAPendingMirrorIsRefused(t *testing.T) {
	s := newXAAStand(t)
	s.realClock()
	s.srv.mirrors.pending = map[string]pendingMirror{"agent://acme/console": {iss: "https://forge.example", at: s.srv.now().Add(time.Minute)}}
	w, body := s.redeemXAA(t, xaaClientID, xaaClientSecret, s.mintIDJAG(t, map[string]any{"jti": "mirror-pending"}), nil)
	if w.Code != http.StatusBadRequest || body["access_token"] != nil {
		t.Fatalf("an agent with a pending mirror redeemed an ID-JAG: %d %v", w.Code, body)
	}
}
