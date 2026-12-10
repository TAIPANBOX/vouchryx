package api

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/vouchryx/internal/agents"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
)

// Two gaps the review of #94 named in invariant 35, closed here.
//
// A removal the list refused (it was full) used to go to the log once and
// never again: the reread had already taken the new file, so the next pass saw
// no change and the removed agent's tokens ran to expiry. Now the server keeps
// it pending and retries it on every pass, saying so each time, until the list
// takes it or every token it could hold expired, and revokes it as of the
// moment of the removal, never as of the retry.
//
// A removal made while the service was down used to revoke nothing, because the
// diff needed the previous list in memory. Now the enrolled agents are kept
// beside the revocation store, and the start revokes every agent that file
// names and the configuration no longer enrols.

// fillList replaces the server's list with one filled to its ceiling by
// entries that all lapse at one wall-clock second, and returns that second.
// The list prunes on every Add, so a fill is quadratic and under -race takes
// seconds: the lapse starts two seconds on and doubles until a fill finishes
// with at least half of it to spare, so the list is still full when the test
// asks it to take a removal.
func fillList(t *testing.T, s *Server) int64 {
	t.Helper()
	for d := int64(2); d <= 256; d *= 2 {
		l := revoke.New()
		lapse := time.Now().Unix() + d
		full := false
		for i := 0; i <= revoke.MaxEntries; i++ {
			if l.Add(revoke.Entry{JTI: "filler-" + itoa(i), Expires: lapse, Actor: "test", Reason: "fill"}) != nil {
				full = true
				break
			}
		}
		if full && lapse-time.Now().Unix() >= d/2 {
			s.Revs = l
			return lapse
		}
	}
	t.Fatal("the list never filled")
	return 0
}

func itoa(i int) string {
	const digits = "0123456789"
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{digits[i%10]}, b...)
	}
	return string(b)
}

func TestARemovalTheFullListRefusedIsRetriedUntilItTakes(t *testing.T) {
	a := newAgentStand(t)
	a.srv.Now = time.Now // the list prunes on the wall clock
	lapse := fillList(t, a.srv)
	a.srv.Cfg.Agents.Replace(withoutTriage(t))

	removedAt := time.Now().Unix()
	got := a.srv.RevokeRemovedAgents([]string{triage})
	if _, failed := got.Failed[triage]; !failed {
		t.Fatalf("control: a full list took the removal: %+v", got)
	}
	if !reflect.DeepEqual(a.srv.PendingRemovals(), []string{triage}) {
		t.Fatalf("pending = %v, want the refused removal kept", a.srv.PendingRemovals())
	}
	// Still full: the next pass tries again, fails again, and says so again.
	again := a.srv.RetryPendingRemovals()
	if _, failed := again.Failed[triage]; !failed {
		t.Fatalf("a pass while the list is still full did not report the pending removal: %+v", again)
	}
	for time.Now().Unix() <= lapse {
		time.Sleep(20 * time.Millisecond)
	}
	done := a.srv.RetryPendingRemovals()
	if len(done.Revoked) != 1 || done.Revoked[0] != triage {
		t.Fatalf("the retry after the list had room did not revoke: %+v", done)
	}
	if len(a.srv.PendingRemovals()) != 0 {
		t.Fatalf("a revoked removal is still pending: %v", a.srv.PendingRemovals())
	}
	if _, ok := a.srv.Revs.Revoked("", triage, removedAt, time.Now()); !ok {
		t.Fatal("the retried removal is not on the list, as of the moment of the removal")
	}
}

// An agent enrolled again before its removal could be written still loses
// what it held before the removal: dropping the removal would leave a token
// lifted from the removed agent working for its whole life, which is the
// failure this invariant closes. What it was given after it came back (a later
// second) is not covered, the same rule as invariant 7.
func TestAPendingRemovalOfAnAgentEnrolledAgainIsRevokedAsOfTheRemoval(t *testing.T) {
	a := newAgentStand(t)
	a.srv.Now = time.Now
	lapse := fillList(t, a.srv)
	removedAt := time.Now().Unix()
	if got := a.srv.RevokeRemovedAgents([]string{triage}); len(got.Failed) != 1 {
		t.Fatalf("control: the full list took the removal: %+v", got)
	}
	for time.Now().Unix() <= lapse {
		time.Sleep(20 * time.Millisecond)
	}
	// triage is still in the stand's registry: it counts as enrolled again.
	got := a.srv.RetryPendingRemovals()
	if !reflect.DeepEqual(got.Revoked, []string{triage}) || len(a.srv.PendingRemovals()) != 0 {
		t.Fatalf("the pending removal of an agent enrolled again was not revoked: %+v %v", got, a.srv.PendingRemovals())
	}
	if !gatewaySees(t, a, "held-before", triage, removedAt) {
		t.Fatal("a token the agent held at its removal still verifies after it was enrolled again")
	}
	if gatewaySees(t, a, "given-after", triage, removedAt+1) {
		t.Fatal("a token given after the agent came back is refused: the retry revoked as of now, not as of the removal")
	}
}

func enrolledFile(t *testing.T, ids ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "revocations.ndjson.enrolled")
	if ids != nil {
		if err := revoke.SaveEnrolled(path, revoke.EnrolledRecord{Enrolled: ids}); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestAnAgentRemovedWhileTheServiceWasDownIsRevokedAtTheStart(t *testing.T) {
	a := wallAgentStand(t)
	jti, sub, iat := a.issuedTo(t, "before-the-stop")
	// The service stops; the agent is taken out; it starts again.
	a.srv.Cfg.Agents.Replace(withoutTriage(t))
	a.srv.EnrolledPath = enrolledFile(t, triage, worker)

	got, err := a.srv.ReconcileEnrolled()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Revoked, []string{triage}) {
		t.Fatalf("revoked %v at the start, want the agent removed while it was down", got.Revoked)
	}
	if !gatewaySees(t, a, jti, sub, iat) {
		t.Fatal("a token the agent held before the stop is not refused after the start")
	}
	held, found, err := revoke.LoadEnrolled(a.srv.EnrolledPath)
	if err != nil || !found || !reflect.DeepEqual(held.Enrolled, []string{worker}) || held.Pending != nil {
		t.Fatalf("the start recorded %v (%v, %v), want the agents enrolled now", held, found, err)
	}
}

func TestTheFirstStartRevokesNobodyAndRecordsWhoIsEnrolled(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.EnrolledPath = enrolledFile(t)
	got, err := a.srv.ReconcileEnrolled()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Revoked) != 0 || len(a.srv.Revs.Active(time.Now())) != 0 {
		t.Fatalf("the first start revoked %v", got.Revoked)
	}
	held, found, _ := revoke.LoadEnrolled(a.srv.EnrolledPath)
	if !found || !reflect.DeepEqual(held.Enrolled, []string{worker, triage}) {
		t.Fatalf("the first start recorded %v, want both agents", held)
	}
}

// With the agents configuration gone altogether, every agent it enrolled is
// removed.
func TestAStartWithNoAgentsConfiguredRevokesEveryAgentRecorded(t *testing.T) {
	a := wallAgentStand(t)
	a.srv.Cfg.Agents = nil
	a.srv.EnrolledPath = enrolledFile(t, triage, worker)
	got, err := a.srv.ReconcileEnrolled()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Revoked, []string{worker, triage}) {
		t.Fatalf("revoked %v, want every recorded agent", got.Revoked)
	}
}

func TestAnEnrolledFileTheStartCannotReadRefusesIt(t *testing.T) {
	for name, body := range map[string]string{
		"not json":         "agent://acme.example/agents/triage\n",
		"an unknown field": `{"enrolled":[],"extra":1}`,
		"not an agent":     `{"enrolled":["user://acme/alice"]}`,
		"no list":          `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			a := wallAgentStand(t)
			path := filepath.Join(t.TempDir(), "enrolled")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			a.srv.EnrolledPath = path
			if _, err := a.srv.ReconcileEnrolled(); err == nil || !strings.Contains(err.Error(), path) {
				t.Fatalf("an unreadable enrolled file did not refuse the start naming it: %v", err)
			}
		})
	}
}

// A removal the list could not take is recorded as pending with the moment it
// was made, so a restart before the retry succeeds tries it again, as of that
// moment, instead of forgetting it.
func TestAPendingRemovalIsKeptInTheRecordAcrossARestart(t *testing.T) {
	a := newAgentStand(t)
	a.srv.Now = time.Now
	a.srv.EnrolledPath = enrolledFile(t, triage, worker)
	next, err := agents.ParseRegistry(worker + "|agents|default|workload:" + clusterIss + "#" + clusterSA)
	if err != nil {
		t.Fatal(err)
	}
	fillList(t, a.srv)
	a.srv.Cfg.Agents.Replace(next)
	removedAt := time.Now().Unix()
	got := a.srv.RevokeRemovedAgents([]string{triage})
	if _, failed := got.Failed[triage]; !failed {
		t.Fatalf("control: the full list took the removal: %+v", got)
	}
	if err := a.srv.RecordEnrolled(); err != nil {
		t.Fatal(err)
	}
	held, _, _ := revoke.LoadEnrolled(a.srv.EnrolledPath)
	if !reflect.DeepEqual(held.Enrolled, []string{worker}) {
		t.Fatalf("the record enrols %v, want the agents enrolled now", held.Enrolled)
	}
	if at, ok := held.Pending[triage]; !ok || at < removedAt || at > removedAt+1 {
		t.Fatalf("the record's pending removals are %v; the refused removal must stay there with its moment (%d)",
			held.Pending, removedAt)
	}
}

// The start takes a pending removal back from the record and revokes it as of
// the moment it was made, even when the agent has been enrolled again since.
func TestAPendingRemovalInTheRecordIsRevokedAtTheStartAsOfItsMoment(t *testing.T) {
	a := wallAgentStand(t)
	removedAt := a.now.Add(-10 * time.Minute).Unix()
	path := filepath.Join(t.TempDir(), "revocations.ndjson.enrolled")
	if err := revoke.SaveEnrolled(path, revoke.EnrolledRecord{
		Enrolled: []string{worker, triage},
		Pending:  map[string]int64{triage: removedAt},
	}); err != nil {
		t.Fatal(err)
	}
	a.srv.EnrolledPath = path
	got, err := a.srv.ReconcileEnrolled()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Revoked, []string{triage}) || len(got.Pending) != 0 {
		t.Fatalf("the start did not revoke the recorded pending removal: %+v", got)
	}
	if !gatewaySees(t, a, "held-at-removal", triage, removedAt) {
		t.Fatal("a token held at the recorded removal still verifies after the start")
	}
	if gatewaySees(t, a, "given-after", triage, removedAt+1) {
		t.Fatal("a token given after the recorded removal is refused: the start revoked as of now, not as of the removal")
	}
	held, _, _ := revoke.LoadEnrolled(path)
	if held.Pending != nil {
		t.Fatalf("a revoked pending removal is still in the record: %v", held.Pending)
	}
}

// A pending removal is given up once every token it could match has expired
// (MaxTTL after the removal), said once, and dropped from the record: nothing
// is left to revoke, and a list kept full for an hour must not grow this set
// for ever.
func TestAPendingRemovalIsGivenUpOnceEveryTokenItCouldMatchHasExpired(t *testing.T) {
	a := newAgentStand(t)
	a.srv.Now = time.Now
	fillList(t, a.srv)
	a.srv.Cfg.Agents.Replace(withoutTriage(t))
	a.srv.RevokeRemovedAgents([]string{triage})
	later := time.Now().Add(config.MaxTTL + time.Second)
	a.srv.Now = func() time.Time { return later }
	got := a.srv.RetryPendingRemovals()
	if !reflect.DeepEqual(got.Expired, []string{triage}) || len(got.Revoked) != 0 {
		t.Fatalf("a removal pending past MaxTTL was not given up: %+v", got)
	}
	if len(a.srv.PendingRemovals()) != 0 {
		t.Fatalf("a given-up removal is still pending: %v", a.srv.PendingRemovals())
	}
}

// An agent removed, enrolled again and removed again while the list is still
// full is pending as of the second removal, which covers the first: keeping the
// first would leave a token given between the two working.
func TestAnAgentRemovedTwiceWhileTheListIsFullIsPendingAsOfTheLaterRemoval(t *testing.T) {
	a := newAgentStand(t)
	a.srv.EnrolledPath = enrolledFile(t)
	first := time.Now()
	a.srv.Now = func() time.Time { return first }
	fillList(t, a.srv)
	a.srv.RevokeRemovedAgents([]string{triage})
	second := first.Add(30 * time.Second)
	a.srv.Now = func() time.Time { return second }
	if got := a.srv.RevokeRemovedAgents([]string{triage}); len(got.Failed) != 1 {
		t.Fatalf("control: the full list took the second removal: %+v", got)
	}
	if err := a.srv.RecordEnrolled(); err != nil {
		t.Fatal(err)
	}
	held, _, _ := revoke.LoadEnrolled(a.srv.EnrolledPath)
	if held.Pending[triage] != second.Unix() {
		t.Fatalf("the removal is pending as of %d, want the later removal %d (the first was %d)",
			held.Pending[triage], second.Unix(), first.Unix())
	}
}

// A removal the list took and the store refused is in force in this process
// and gone from the next one, so the record keeps it pending and the next start
// revokes it again, as of the removal, saying the store failed if it still does.
func TestARemovalTheStoreRefusedIsRevokedAgainByTheNextStart(t *testing.T) {
	a := wallAgentStand(t)
	jti, sub, iat := a.issuedTo(t, "before-the-removal")
	path := enrolledFile(t, triage, worker)
	a.srv.EnrolledPath = path
	a.srv.Store = &failingStore{}
	a.srv.Cfg.Agents.Replace(withoutTriage(t))
	got := a.srv.RevokeRemovedAgents([]string{triage})
	if got.StoreErr == nil || !reflect.DeepEqual(got.Revoked, []string{triage}) {
		t.Fatalf("control: want the list to take the removal and the store to refuse it: %+v", got)
	}
	if err := a.srv.RecordEnrolled(); err != nil {
		t.Fatal(err)
	}
	held, _, _ := revoke.LoadEnrolled(path)
	if held.Pending[triage] != a.now.Unix() {
		t.Fatalf("the record's pending removals are %v; one the store refused must stay there with its moment %d",
			held.Pending, a.now.Unix())
	}

	// The next start: a fresh list, the agent still not enrolled, the store
	// still refusing.
	b := wallAgentStand(t)
	b.srv.Cfg.Agents.Replace(withoutTriage(t))
	b.srv.EnrolledPath = path
	b.srv.Store = &failingStore{}
	got, err := b.srv.ReconcileEnrolled()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Revoked, []string{triage}) {
		t.Fatalf("the next start revoked %v, want the removal the store had refused", got.Revoked)
	}
	if got.Durable || got.StoreErr == nil {
		t.Fatalf("the start reported a removal the store refused again as durable: %+v", got)
	}
	if !gatewaySees(t, b, jti, sub, iat) {
		t.Fatal("after the start a token the removed agent held still verifies")
	}
}

// A reread whose retry reaches a store that refuses it says so: the
// operator reads that a restart would forget the retried removal (and that the
// record keeps it), rather than a pass reported durable.
func TestARereadWhoseRetryTheStoreRefusedSaysItIsNotDurable(t *testing.T) {
	a := newAgentStand(t)
	a.srv.Now = time.Now
	lapse := fillList(t, a.srv)
	a.srv.Cfg.Agents.Replace(withoutTriage(t))
	if got := a.srv.RevokeRemovedAgents([]string{triage}); len(got.Failed) != 1 {
		t.Fatalf("control: the full list took the removal: %+v", got)
	}
	for time.Now().Unix() <= lapse {
		time.Sleep(20 * time.Millisecond)
	}
	a.srv.Store = &failingStore{}
	got, said := a.srv.ReloadAgents()
	if !reflect.DeepEqual(got.Revoked, []string{triage}) || !said {
		t.Fatalf("control: the pass did not retry the removal or did not say so: %+v %v", got, said)
	}
	if got.Durable || got.StoreErr == nil {
		t.Fatalf("a pass whose retry the store refused was reported durable: %+v", got)
	}
}
