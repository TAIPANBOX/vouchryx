package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/TAIPANBOX/vouchryx/internal/audit"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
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
	j, _, err := audit.Open(path, nil)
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

func bodyOf(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("the answer is not JSON: %s", w.Body)
	}
	return body
}

// A revocation the journal did not record is in force, and the answer says so
// beside the error, so a caller does not repeat it; one that repeats it anyway
// does not grow the list (revoke.List.Add holds it once).
func TestARevocationNotRecordedSaysItIsInForceAndARepeatIsHeldOnce(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.Store = &recordingStore{}
	a.srv.Audit = &fakeJournal{}
	before := len(a.srv.Revs.Active(a.srv.now()))
	for i := 0; i < 4; i++ {
		w := a.ban(t, triage)
		b := bodyOf(t, w)
		if w.Code != http.StatusServiceUnavailable || b["error"] != "temporarily_unavailable" ||
			b["revoked"] != true || b["banned"] != true || b["durable"] != true {
			t.Fatalf("a ban in force and not recorded answered %d %v", w.Code, b)
		}
	}
	if got := len(a.srv.Revs.Active(a.srv.now())) - before; got != 1 {
		t.Fatalf("four repeats of one ban are %d entries", got)
	}
}

// The same holds for a revocation the store refused: in force here, said.
func TestARevocationTheStoreRefusedSaysItIsInForce(t *testing.T) {
	s := wallClockStand(t)
	s.srv.Store = &failingStore{}
	w := s.revoke(t, wellFormedRevocation, revokeTestKey)
	if b := bodyOf(t, w); w.Code != http.StatusServiceUnavailable || b["revoked"] != true || b["durable"] != false {
		t.Fatalf("a revocation the store refused answered %d %v", w.Code, b)
	}
}

// A lift whose own record failed is in force, and the answer says so.
func TestALiftWhoseRecordFailedSaysItWasLifted(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.Store = &recordingStore{}
	a.srv.Audit = &fakeJournal{take: 1, hideBroken: true}
	if w := a.ban(t, triage); w.Code != http.StatusOK {
		t.Fatalf("ban: %d", w.Code)
	}
	w := a.lift(t, liftTriage, revokeTestKey)
	if b := bodyOf(t, w); w.Code != http.StatusServiceUnavailable || b["lifted"] != true || b["error"] != "temporarily_unavailable" {
		t.Fatalf("a lift in force and not recorded answered %d %v", w.Code, b)
	}
}

// An agent's removal the store refused is in force here and forgotten by a
// restart, and its line says so.
func TestARemovalTheStoreRefusedIsRecordedAsNotDurable(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.Store = &failingStore{}
	path := withJournal(t, a.srv)
	a.srv.Cfg.Agents.Replace(withoutTriage(t))
	if got := a.srv.RevokeRemovedAgents([]string{triage}); len(got.Revoked) != 1 {
		t.Fatalf("the removal: %+v", got)
	}
	if r := onlyRecord(t, path); r.Action != audit.ActionAgentRemoved || r.Durable {
		t.Fatalf("a removal only memory holds is recorded as %+v", r)
	}
}

// blockingStore holds the first lift inside the store's step until released.
type blockingStore struct {
	entered, release chan struct{}
	once             sync.Once
}

func (b *blockingStore) Append(e revoke.Entry) error {
	if e.Lift {
		b.once.Do(func() {
			close(b.entered)
			<-b.release
		})
	}
	return nil
}

// Two lifts of one subject at once lift it once: whether the subject is
// banned is asked in the same step as the lift, so the second one, which
// waited for the first, finds no ban and is recorded as refused.
func TestTwoLiftsAtOnceRecordOneLift(t *testing.T) {
	a := wallAgentStand(t)
	path := withJournal(t, a.srv)
	if w := a.ban(t, triage); w.Code != http.StatusOK {
		t.Fatalf("ban: %d", w.Code)
	}
	st := &blockingStore{entered: make(chan struct{}), release: make(chan struct{})}
	a.srv.Store = st
	codes := make(chan int, 2)
	go func() { codes <- a.lift(t, liftTriage, revokeTestKey).Code }()
	<-st.entered
	go func() { codes <- a.lift(t, liftTriage, revokeTestKey).Code }()
	time.Sleep(50 * time.Millisecond) // the second lift reaches the step and waits
	close(st.release)
	got := []int{<-codes, <-codes}
	sort.Ints(got)
	if got[0] != http.StatusOK || got[1] != http.StatusBadRequest {
		t.Fatalf("two lifts at once answered %v, want one 200 and one subject_not_banned", got)
	}
	lifts := 0
	for _, r := range journal(t, path) {
		if r.Action == audit.ActionLift && r.Outcome == audit.Applied {
			lifts++
		}
	}
	if lifts != 1 {
		t.Fatalf("two lifts at once recorded %d applied lifts", lifts)
	}
}

// A refusal costs the caller nothing, so its line keeps at most
// RefusedFieldBytes of each free-text field, and says how long it was.
func TestARefusedLineCutsItsFreeText(t *testing.T) {
	a := wallAgentStand(t)
	path := withJournal(t, a.srv)
	long := strings.Repeat("é", 5000) // 10,000 bytes, cut on a rune boundary
	body := `{"reason":"` + long + `","subject":"agent://acme/triage"}`
	if w := a.revoke(t, body, revokeTestKey); w.Code != http.StatusBadRequest {
		t.Fatalf("a revocation with no actor answered %d", w.Code)
	}
	r := onlyRecord(t, path)
	if r.Outcome != audit.Refused || len(r.Reason) > RefusedFieldBytes+40 ||
		!strings.HasSuffix(r.Reason, "...(cut, 10000 bytes)") || !utf8.ValidString(r.Reason) {
		t.Fatalf("the refused line keeps a reason of %d bytes: %.80q", len(r.Reason), r.Reason)
	}
}

// Two lines in one second keep their order in the record itself.
func TestALineIsStampedToTheNanosecond(t *testing.T) {
	s := newStand(t)
	at := time.Unix(s.srv.now().Unix(), 123_456_789)
	s.srv.Now = func() time.Time { return at }
	path := withJournal(t, s.srv)
	_ = s.revoke(t, `{"jti":"tok-1","actor":"user://acme/alice","reason":"r"}`, revokeTestKey)
	ts, err := time.Parse(time.RFC3339Nano, onlyRecord(t, path).TS)
	if err != nil || !ts.Equal(s.srv.now().UTC()) {
		t.Fatalf("the line is stamped %v (%v), want %v", ts, err, s.srv.now().UTC())
	}
}

// A broken journal is said by /healthz without failing it: tokens are still
// issued, and a restart is what brings the journal back.
func TestTheHealthRouteSaysTheJournalIsBroken(t *testing.T) {
	s := newStand(t)
	get := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.srv.Routes().ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
		return w
	}
	s.srv.Audit = &fakeJournal{take: 1}
	if w := get(); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "audit_journal") {
		t.Fatalf("a working journal: %d %s", w.Code, w.Body)
	}
	s.srv.Audit = &fakeJournal{broken: errors.New("no space left on device")}
	if w := get(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"audit_journal":"not_durable"`) {
		t.Fatalf("a broken journal: %d %s", w.Code, w.Body)
	}
}
