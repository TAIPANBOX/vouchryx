package api

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TAIPANBOX/vouchryx/internal/revoke"
)

// The revocation store is compacted while the service runs (invariant 17).
// These tests hold the server's half: one lock orders every write and its
// effect against a compaction, a compaction is asked only when it is due, and
// a compaction that wrote what the store had refused makes it durable.

// hookStore is a real store with a seam on each write and each compaction.
type hookStore struct {
	*revoke.Store
	onAppend  func(revoke.Entry)
	onCompact func([]revoke.Entry)
	compacted atomic.Int32
	// refused, while set, refuses every write the way a broken store does, and
	// a compaction that succeeds clears it (the disk had room again).
	mu      sync.Mutex
	refused bool
}

func (h *hookStore) Append(e revoke.Entry) error {
	h.mu.Lock()
	refused := h.refused
	h.mu.Unlock()
	if refused {
		return errors.New("no space left on device")
	}
	err := h.Store.Append(e)
	if h.onAppend != nil {
		h.onAppend(e)
	}
	return err
}

func (h *hookStore) Due(live int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.refused || h.Store.Due(live)
}

func (h *hookStore) Compact(entries []revoke.Entry) (revoke.Compacted, error) {
	h.compacted.Add(1)
	if h.onCompact != nil {
		h.onCompact(entries)
	}
	got, err := h.Store.Compact(entries)
	if err == nil {
		h.mu.Lock()
		if h.refused {
			got.Recovered = true
		}
		h.refused = false
		h.mu.Unlock()
	}
	return got, err
}

func realStore(t *testing.T) (*hookStore, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "revocations.ndjson")
	st, _, err := revoke.OpenStore(path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &hookStore{Store: st}, path
}

// reopened is what the next start restores from the file at path.
func reopened(t *testing.T, h *hookStore, path string) *revoke.List {
	t.Helper()
	_ = h.Close()
	st, got, err := revoke.OpenStore(path, time.Now())
	if err != nil {
		t.Fatalf("reopening the store: %v", err)
	}
	defer st.Close()
	l := revoke.New()
	for _, e := range append(append([]revoke.Entry{}, got.Active...), got.Standing...) {
		if err := l.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

// A lift writes to the disk, then lifts in memory (invariant 25). A compaction
// that took its snapshot between the two would rewrite the file WITH the ban
// and WITHOUT the lift: the caller was told the ban is lifted and the next
// restart would ban the agent again. The compaction waits for the lift.
func TestACompactionBetweenALiftsWriteAndItsEffectDoesNotBringTheBanBack(t *testing.T) {
	a := wallAgentStand(t)
	h, path := realStore(t)
	a.srv.Store = h
	if w := a.ban(t, triage); w.Code != http.StatusOK {
		t.Fatalf("ban: %d", w.Code)
	}
	written, release := make(chan struct{}), make(chan struct{})
	h.onAppend = func(e revoke.Entry) {
		if e.Lift {
			close(written)
			<-release
		}
	}
	lifted := make(chan int)
	go func() { lifted <- a.lift(t, liftTriage, revokeTestKey).Code }()
	<-written
	compacted := make(chan StoreCompaction)
	go func() {
		got, _ := a.srv.CompactStore(true)
		compacted <- got
	}()
	var got StoreCompaction
	select {
	case got = <-compacted:
		// The compaction ran inside the lift's window: the race this test is
		// for. The lift is let go and the file read below.
		close(release)
	case <-time.After(300 * time.Millisecond):
		close(release)
		got = <-compacted
	}
	if code := <-lifted; code != http.StatusOK {
		t.Fatalf("the lift answered %d", code)
	}
	if got.Err != nil || h.compacted.Load() == 0 {
		t.Fatalf("the compaction did not run: %+v", got)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), `"lift"`) || strings.Contains(string(raw), `"ban":true`) {
		t.Fatalf("the compacted file still bans the lifted agent or keeps the lift: %s", raw)
	}
	if _, banned := reopened(t, h, path).Banned([]string{triage}); banned {
		t.Fatal("a compaction between a lift's write and its effect brought the ban back across a restart")
	}
}

// Two hundred revocations racing compactions all survive the restart: none is
// written to a file a compaction then replaced, and none is left out of a
// snapshot taken before it reached the list.
func TestARevocationRacingACompactionSurvivesARestart(t *testing.T) {
	s := wallClockStand(t)
	h, path := realStore(t)
	s.srv.Store = h
	const writers = 200
	var wg sync.WaitGroup
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				if got, _ := s.srv.CompactStore(true); got.Err != nil {
					t.Errorf("a compaction failed: %v", got.Err)
				}
			}
		}
	}()
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"subject":"agent://acme/r-%d","actor":"user://acme/alice","reason":"race"}`, i)
			if w := s.revoke(t, body, revokeTestKey); w.Code != http.StatusOK {
				t.Errorf("revocation %d answered %d: %s", i, w.Code, w.Body)
			}
		}(i)
	}
	wg.Wait()
	close(stop)
	<-done
	if h.compacted.Load() == 0 {
		t.Fatal("no compaction ran while the revocations were written")
	}
	l := reopened(t, h, path)
	now := time.Now()
	for i := 0; i < writers; i++ {
		if _, ok := l.Revoked("", fmt.Sprintf("agent://acme/r-%d", i), now.Unix()-1, now); !ok {
			t.Fatalf("revocation %d was answered 200 and is gone after the restart", i)
		}
	}
}

// A store that refused a write (invariant 17) is due for a compaction at the
// next pass, and that compaction writes everything memory holds: the
// revocation a caller was answered 503 for, and the removal the store missed
// (invariant 35), which then leaves the enrolled record's pending list
// because a restart no longer forgets it.
func TestACompactionMakesWhatTheStoreRefusedDurable(t *testing.T) {
	a := wallAgentStand(t)
	h, path := realStore(t)
	a.srv.Store = h
	a.srv.EnrolledPath = enrolledFile(t, triage, worker)
	h.refused = true
	if w := a.revoke(t, `{"subject":"user://acme/bob","actor":"user://acme/alice","reason":"r"}`, revokeTestKey); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("control: a revocation the store refused answered %d", w.Code)
	}
	a.srv.Cfg.Agents.Replace(withoutTriage(t))
	if got := a.srv.RevokeRemovedAgents([]string{triage}); got.StoreErr == nil {
		t.Fatalf("control: the store took the removal: %+v", got)
	}
	if err := a.srv.RecordEnrolled(); err != nil {
		t.Fatal(err)
	}
	got, ok := a.srv.CompactStore(false)
	if !ok || got.Err != nil {
		t.Fatalf("a store that refused a write was not compacted at the next pass: ok=%v %+v", ok, got)
	}
	if !got.Recovered || got.Undurable != 1 || got.RecordErr != nil {
		t.Fatalf("the compaction reported %+v, want the recovery and the one removal made durable", got)
	}
	held, _, err := revoke.LoadEnrolled(a.srv.EnrolledPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, pending := held.Pending[triage]; pending {
		t.Fatalf("the record still holds the removal the compaction made durable: %v", held.Pending)
	}
	if w := a.revoke(t, `{"subject":"user://acme/carol","actor":"user://acme/alice","reason":"r"}`, revokeTestKey); w.Code != http.StatusOK {
		t.Fatalf("after the compaction a revocation answered %d", w.Code)
	}
	l := reopened(t, h, path)
	now := time.Now()
	for _, sub := range []string{"user://acme/bob", triage, "user://acme/carol"} {
		if _, ok := l.Revoked("", sub, now.Unix()-1, now); !ok {
			t.Errorf("%s is not revoked after the restart", sub)
		}
	}
}

// A pass compacts only a store that is due; a forced compaction always runs;
// a store that cannot compact (a test's, or none) is never asked.
func TestAStoreIsCompactedOnlyWhenDue(t *testing.T) {
	s := wallClockStand(t)
	h, _ := realStore(t)
	s.srv.Store = h
	if _, ok := s.srv.CompactStore(false); ok {
		t.Fatal("a fresh store was compacted at a pass")
	}
	if got, ok := s.srv.CompactStore(true); !ok || got.Err != nil {
		t.Fatalf("a forced compaction did not run: ok=%v %+v", ok, got)
	}
	s.srv.Store = &recordingStore{}
	if _, ok := s.srv.CompactStore(true); ok {
		t.Fatal("a store with no compaction was compacted")
	}
	s.srv.Store = nil
	if _, ok := s.srv.CompactStore(true); ok {
		t.Fatal("no store at all was compacted")
	}
}

// A revocation, and an agent's removal, that reach the list while a
// compaction holds its snapshot are not lost by it: without the lock both are
// appended to the file the compaction is about to replace, and the
// replacement, written from a snapshot taken before them, leaves them out.
// Both were answered as durable.
func TestARevocationDuringACompactionIsNotLostByIt(t *testing.T) {
	a := wallAgentStand(t)
	h, path := realStore(t)
	a.srv.Store = h
	snapshotted, release := make(chan struct{}), make(chan struct{})
	h.onCompact = func([]revoke.Entry) {
		close(snapshotted)
		<-release
	}
	compacted := make(chan StoreCompaction)
	go func() {
		got, _ := a.srv.CompactStore(true)
		compacted <- got
	}()
	<-snapshotted
	written := make(chan int)
	go func() {
		written <- a.revoke(t, `{"subject":"user://acme/bob","actor":"user://acme/alice","reason":"r"}`, revokeTestKey).Code
	}()
	removed := make(chan AgentsReload)
	go func() {
		a.srv.Cfg.Agents.Replace(withoutTriage(t))
		removed <- a.srv.RevokeRemovedAgents([]string{triage})
	}()
	var code int
	var removal AgentsReload
	got := 0
	timeout := time.After(300 * time.Millisecond)
	for got < 2 {
		select {
		case code = <-written:
			got++
		case removal = <-removed:
			got++
		case <-timeout:
			got = 2
		}
	}
	close(release)
	if c := <-compacted; c.Err != nil {
		t.Fatal(c.Err)
	}
	if code == 0 {
		code = <-written
	}
	if removal.Revoked == nil {
		removal = <-removed
	}
	if code != http.StatusOK || !removal.Durable {
		t.Fatalf("control: the revocation answered %d and the removal %+v", code, removal)
	}
	l := reopened(t, h, path)
	now := time.Now()
	for _, sub := range []string{"user://acme/bob", triage} {
		if _, ok := l.Revoked("", sub, now.Unix()-1, now); !ok {
			t.Errorf("%s was answered as durable and a compaction running beside it lost it", sub)
		}
	}
}
