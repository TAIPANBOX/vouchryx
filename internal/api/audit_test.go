package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TAIPANBOX/vouchryx/internal/audit"
)

// Invariant 39: every revoke, ban, lift and agent removal is a line of the
// audit journal, written in the same step as the change and before the
// answer. The event stream files only an agent's history (SPEC 6.1) and the
// store forgets what has expired, so before this a revocation by jti, a ban
// of a person and every lift left nothing but a log line.

const auditReason = "credential pasted in INC-4471"

func withJournal(t *testing.T, s *Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.ndjson")
	j, _, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	s.Audit = j
	return path
}

func journal(t *testing.T, path string) []audit.Record {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Record
	for _, l := range bytes.Split(raw, []byte("\n")) {
		if len(l) == 0 {
			continue
		}
		var r audit.Record
		if err := json.Unmarshal(l, &r); err != nil {
			t.Fatalf("a journal line is not a record: %q", l)
		}
		out = append(out, r)
	}
	return out
}

func onlyRecord(t *testing.T, path string) audit.Record {
	t.Helper()
	got := journal(t, path)
	if len(got) != 1 {
		t.Fatalf("the journal holds %d lines, want 1: %+v", len(got), got)
	}
	return got[0]
}

func TestARevocationByJTIIsInTheAuditJournal(t *testing.T) {
	// The stand's clock is frozen months away from the wall clock, so a line
	// stamped at the wall clock rather than the server's is caught.
	s := newStand(t)
	path := withJournal(t, s.srv)
	w := s.revoke(t, `{"jti":"tok-41","actor":"user://acme/alice","reason":"`+auditReason+`"}`, revokeTestKey)
	if w.Code != http.StatusOK {
		t.Fatalf("the revocation answered %d: %s", w.Code, w.Body)
	}
	r := onlyRecord(t, path)
	want := audit.Record{
		Schema: audit.Schema, TS: s.now.UTC().Format(time.RFC3339),
		Action: audit.ActionRevoke, Outcome: audit.Applied, JTI: "tok-41",
		Actor: "user://acme/alice", Reason: auditReason, Key: "key:" + keyFingerprint(revokeTestKey),
		Expires: s.now.Add(time.Hour).Unix(),
	}
	if r != want {
		t.Fatalf("the record is %+v, want %+v", r, want)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), revokeTestKey) {
		t.Fatal("the revoke key itself reached the journal")
	}
}

// A person is not an agent, so no event is filed (SPEC 6.1); the journal is
// the record, and it says whether the store took it.
func TestABanOfAPersonIsInTheAuditJournalAndSaysItIsDurable(t *testing.T) {
	for _, store := range []bool{false, true} {
		s := wallClockStand(t)
		if store {
			s.srv.Store = &recordingStore{}
		}
		path := withJournal(t, s.srv)
		w := s.revoke(t, `{"subject":"user://acme/alice","ban":true,"actor":"user://acme/op","reason":"`+auditReason+`"}`, revokeTestKey)
		if w.Code != http.StatusOK {
			t.Fatalf("the ban answered %d: %s", w.Code, w.Body)
		}
		r := onlyRecord(t, path)
		if r.Action != audit.ActionBan || r.Outcome != audit.Applied || r.Subject != "user://acme/alice" ||
			r.IssuedBefore != s.now.Unix() || r.Durable != store || r.Reason != auditReason {
			t.Fatalf("store=%v: the record is %+v", store, r)
		}
	}
}

func TestARevocationTheStoreRefusedIsRecordedAsNotDurable(t *testing.T) {
	s := wallClockStand(t)
	s.srv.Store = &failingStore{}
	path := withJournal(t, s.srv)
	if w := s.revoke(t, wellFormedRevocation, revokeTestKey); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a revocation the store refused answered %d", w.Code)
	}
	if r := onlyRecord(t, path); r.Outcome != audit.Applied || r.Durable {
		t.Fatalf("a revocation in force here and not on disk is recorded as %+v", r)
	}
}

func TestALiftIsInTheAuditJournal(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.Store = &recordingStore{}
	path := withJournal(t, a.srv)
	if w := a.ban(t, triage); w.Code != http.StatusOK {
		t.Fatalf("ban: %d", w.Code)
	}
	if w := a.lift(t, liftTriage, revokeTestKey); w.Code != http.StatusOK {
		t.Fatalf("lift: %d %s", w.Code, w.Body)
	}
	got := journal(t, path)
	if len(got) != 2 {
		t.Fatalf("a ban and a lift left %d lines", len(got))
	}
	l := got[1]
	if l.Action != audit.ActionLift || l.Outcome != audit.Applied || l.Subject != triage ||
		l.Actor != "user://acme.example/op" || l.Reason != "the agent was fixed" ||
		l.Key != "key:"+keyFingerprint(revokeTestKey) || !l.Durable {
		t.Fatalf("the lift is recorded as %+v", l)
	}
}

// An authenticated request that named a party and was refused changed nothing,
// and is recorded with why. A request with no key never reaches the journal:
// nobody was authenticated to have asked.
func TestARefusedActionIsRecordedWithWhyAndAnUnauthenticatedOneIsNot(t *testing.T) {
	a := scopedStand(t)
	path := withJournal(t, a.srv)
	if w := a.revoke(t, wellFormedRevocation, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("control: no key answered %d", w.Code)
	}
	if w := a.revoke(t, wellFormedRevocation, "not-a-configured-key-0123456789"); w.Code != http.StatusUnauthorized {
		t.Fatalf("control: a wrong key answered %d", w.Code)
	}
	if got := journal(t, path); len(got) != 0 {
		t.Fatalf("an unauthenticated request was recorded: %+v", got)
	}
	cases := []struct {
		send    func() int
		action  string
		refusal string
	}{
		{func() int { return a.lift(t, liftJSON(person), revokeTestKey).Code }, audit.ActionLift, "subject_not_banned"},
		{func() int { return a.revoke(t, banJSON(triage), bridgeKey).Code }, audit.ActionBan, "subject_outside_revoke_key_scope"},
		{func() int {
			return a.revoke(t, `{"jti":"x","actor":"user://a/b","reason":"r","expires_in_seconds":999999}`, revokeTestKey).Code
		}, audit.ActionRevoke, "revocation_ttl_too_long"},
		{func() int { return a.revoke(t, `{"jti":"x","actor":"user://a/b"}`, revokeTestKey).Code }, audit.ActionRevoke, "revocation_names_no_actor_or_reason"},
		{func() int {
			return a.revoke(t, `{"jti":"x","ban":true,"actor":"user://a/b","reason":"r"}`, revokeTestKey).Code
		}, audit.ActionBan, "ban_names_a_subject_only"},
		{func() int { return a.revoke(t, `{"actor":"user://a/b","reason":"r"}`, revokeTestKey).Code }, audit.ActionRevoke, "revocation_names_nobody"},
		{func() int { return a.lift(t, `{"subject":"`+person+`"}`, revokeTestKey).Code }, audit.ActionLift, "lift_names_no_subject_actor_or_reason"},
	}
	for i, c := range cases {
		if code := c.send(); code == http.StatusOK {
			t.Fatalf("case %d (%s) was not refused", i, c.refusal)
		}
		got := journal(t, path)
		if len(got) != i+1 {
			t.Fatalf("case %d (%s): the journal holds %d lines", i, c.refusal, len(got))
		}
		r := got[i]
		if r.Action != c.action || r.Outcome != audit.Refused || r.Refusal != c.refusal || r.Durable || r.Key == "" {
			t.Fatalf("case %d: recorded %+v, want a refused %s for %s", i, r, c.action, c.refusal)
		}
	}
	if len(a.srv.Revs.Active(a.srv.now())) != 0 {
		t.Fatalf("a refused action changed the list: %+v", a.srv.Revs.Active(a.srv.now()))
	}
}

func TestARemovedAgentIsInTheAuditJournal(t *testing.T) {
	a := wallAgentStand(t)
	path := withJournal(t, a.srv)
	a.srv.Cfg.Agents.Replace(withoutTriage(t))
	if got := a.srv.RevokeRemovedAgents([]string{triage}); len(got.Revoked) != 1 || got.AuditErr != nil {
		t.Fatalf("the removal: %+v", got)
	}
	r := onlyRecord(t, path)
	src := a.srv.Cfg.AgentsSource()
	if r.Action != audit.ActionAgentRemoved || r.Outcome != audit.Applied || r.Subject != triage ||
		r.Actor != RemovalActor(src) || r.Reason != RemovalReason(src) || r.Key != "" ||
		r.IssuedBefore != a.srv.now().Unix() || r.Expires == 0 {
		t.Fatalf("the removal is recorded as %+v", r)
	}
}

// fakeJournal takes `take` writes and refuses every later one; with
// hideBroken its Broken says nothing until the refusal it is about to make.
type fakeJournal struct {
	mu         sync.Mutex
	take       int
	hideBroken bool
	got        []audit.Record
	broken     error
}

func (f *fakeJournal) Append(r audit.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.broken != nil {
		return f.broken
	}
	if len(f.got) >= f.take {
		f.broken = errors.New("no space left on device")
		return f.broken
	}
	f.got = append(f.got, r)
	return nil
}

func (f *fakeJournal) Broken() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hideBroken {
		return nil
	}
	return f.broken
}

func reasonOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	code, _ := body["error"].(string)
	return code
}

// Ending an authority never waits on its record: the revocation is in force
// and on the store, and the caller is told it is not recorded.
func TestARevocationTheJournalRefusedStaysInForceAndAnswers503(t *testing.T) {
	a := wallAgentStand(t)
	st := &recordingStore{}
	a.srv.Store = st
	a.srv.Audit = &fakeJournal{}
	log := captureLog(t)
	w := a.ban(t, triage)
	if w.Code != http.StatusServiceUnavailable || reasonOf(t, w) != "temporarily_unavailable" {
		t.Fatalf("a ban the journal refused answered %d %s", w.Code, w.Body)
	}
	if !strings.Contains(log.String(), "audit_not_durable") {
		t.Fatalf("the log does not say why: %s", log)
	}
	if _, ok := a.srv.Revs.Banned([]string{triage}); !ok || len(st.got) != 1 {
		t.Fatalf("a ban the journal refused is not in force: banned=%v, store=%d", ok, len(st.got))
	}
	if got, _ := a.issue(t, a.triageAsks(t, "after")); got.Code == http.StatusOK {
		t.Fatal("the banned agent got a token after the journal refused the ban's record")
	}
}

// A lift gives an authority back, and is not made while the journal cannot
// record it.
func TestALiftIsNotMadeWhileTheJournalIsBroken(t *testing.T) {
	a := wallAgentStand(t)
	st := &recordingStore{}
	a.srv.Store = st
	a.srv.Audit = &fakeJournal{take: 1}
	if w := a.ban(t, triage); w.Code != http.StatusOK {
		t.Fatalf("ban: %d", w.Code)
	}
	// The journal breaks on the next write, which is this revocation's.
	if w := a.revoke(t, wellFormedRevocation, revokeTestKey); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("control: a revocation on a breaking journal answered %d", w.Code)
	}
	log := captureLog(t)
	w := a.lift(t, liftTriage, revokeTestKey)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(log.String(), "audit_not_durable") {
		t.Fatalf("a lift on a broken journal answered %d (%s)", w.Code, log)
	}
	if _, ok := a.srv.Revs.Banned([]string{triage}); !ok {
		t.Fatal("a lift with no record lifted the ban")
	}
	for _, e := range st.got {
		if e.Lift {
			t.Fatal("a lift with no record reached the store")
		}
	}
}

// The first write that fails may be a lift's own: it is in force (the store
// has it, so memory agrees), and the caller and the log are told it is not
// recorded.
func TestALiftWhoseOwnRecordFailedIsInForceAndSaysSo(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.Store = &recordingStore{}
	a.srv.Audit = &fakeJournal{take: 1, hideBroken: true}
	if w := a.ban(t, triage); w.Code != http.StatusOK {
		t.Fatalf("ban: %d", w.Code)
	}
	log := captureLog(t)
	w := a.lift(t, liftTriage, revokeTestKey)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(log.String(), "audit_not_durable") {
		t.Fatalf("a lift whose record failed answered %d (%s)", w.Code, log)
	}
	if _, ok := a.srv.Revs.Banned([]string{triage}); ok {
		t.Fatal("a lift on the store is not in force in memory, so a restart would disagree with this process")
	}
}

func TestARemovalTheJournalRefusedIsInForceAndSaysSo(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.Audit = &fakeJournal{}
	a.srv.Cfg.Agents.Replace(withoutTriage(t))
	got := a.srv.RevokeRemovedAgents([]string{triage})
	if got.AuditErr == nil || len(got.Revoked) != 1 {
		t.Fatalf("a removal the journal refused: %+v", got)
	}
	if _, ok := a.srv.Revs.RevokedAny("", []string{triage}, a.srv.now().Unix(), a.srv.now()); !ok {
		t.Fatal("a removal the journal refused is not in force")
	}
}

// A pending removal the list takes on a later pass is recorded then, as of
// the moment of the removal, through the reload the watcher runs.
func TestAPendingRemovalIsRecordedWhenTheListTakesIt(t *testing.T) {
	a := wallAgentStand(t)
	path := withJournal(t, a.srv)
	removed := a.srv.now()
	a.srv.keepPending(triage, removed)
	out := a.srv.RetryPendingRemovals()
	if len(out.Revoked) != 1 {
		t.Fatalf("the retry: %+v", out)
	}
	if r := onlyRecord(t, path); r.Action != audit.ActionAgentRemoved || r.IssuedBefore != removed.Unix() {
		t.Fatalf("the retried removal is recorded as %+v", r)
	}
}

// A removal the list took on a pass's retry and the journal refused is
// carried into what the pass reports, which is what the log line reads.
func TestARetriedRemovalTheJournalRefusedIsReportedByThePass(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.Audit = &fakeJournal{}
	a.srv.keepPending(triage, a.srv.now())
	out, _ := a.srv.ReloadAgents()
	if len(out.Revoked) != 1 || out.AuditErr == nil {
		t.Fatalf("the pass reports %+v; the retried removal's refused record is missing", out)
	}
}

// The journal is never served: nothing any route answers carries a reason it
// holds. A control, true before and after, kept against a route added later.
func TestNothingServedCarriesTheJournal(t *testing.T) {
	a := wallAgentStand(t)
	withJournal(t, a.srv)
	if w := a.ban(t, "user://acme.example/alice"); w.Code != http.StatusOK {
		t.Fatalf("ban: %d", w.Code)
	}
	for _, p := range []string{"/v1/revocations", "/.well-known/jwks.json", "/.well-known/oauth-authorization-server", "/healthz", "/v1/audit", "/audit"} {
		w := httptest.NewRecorder()
		a.srv.Routes().ServeHTTP(w, httptest.NewRequest("GET", "http://vouchryx.test"+p, nil))
		if strings.Contains(w.Body.String(), "stopped from the console") || strings.Contains(w.Body.String(), audit.Schema) {
			t.Fatalf("GET %s serves the journal: %s", p, w.Body)
		}
	}
}
