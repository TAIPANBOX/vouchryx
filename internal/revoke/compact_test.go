package revoke

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// One process owns a store (invariant 38), and its compaction runs while it
// serves (invariant 17). These tests hold both halves at the package level;
// internal/manifest holds the lock against a second built binary.

func entryFor(jti string, now time.Time) Entry {
	return Entry{JTI: jti, Expires: now.Add(time.Hour).Unix(), Actor: "user://a/b", Reason: "r"}
}

func openStore(t *testing.T, path string, now time.Time) *Store {
	t.Helper()
	st, _, err := OpenStore(path, now)
	if err != nil {
		t.Fatalf("opening the store: %v", err)
	}
	return st
}

func jtis(l *List, now time.Time) []string {
	var out []string
	for _, e := range l.Active(now) {
		if e.JTI != "" {
			out = append(out, e.JTI)
		}
	}
	return out
}

func holds(l *List, now time.Time, want ...string) bool {
	got := map[string]bool{}
	for _, j := range jtis(l, now) {
		got[j] = true
	}
	for _, w := range want {
		if !got[w] {
			return false
		}
	}
	return true
}

// A second open of a store another holder has open is refused, names the
// path, and leaves the file exactly as it was: the lock is taken before the
// file is read, because a second process that compacted on open would rewrite
// the file under the first one's append handle.
func TestASecondOpenOfTheSameStoreIsRefusedAndTouchesNothing(t *testing.T) {
	path, now := storePath(t), time.Now()
	first := openStore(t, path, now)
	defer first.Close()
	// An expired line the second open would drop if it compacted.
	if err := first.Append(Entry{JTI: "old", Expires: now.Add(-time.Minute).Unix(), Actor: "a", Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	if err := first.Append(entryFor("a", now)); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := OpenStore(path, now)
	if err == nil {
		_ = second.Close()
		t.Fatal("a second open of a store already open was allowed; two processes would each answer for revocations the other cannot see")
	}
	if !errors.Is(err, ErrStoreInUse) || !strings.Contains(err.Error(), path) {
		t.Fatalf("the refusal does not say the store is in use, naming %s: %v", path, err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("the refused open changed the file:\nbefore %s\nafter  %s", before, after)
	}
}

// Closing the store releases the lock, so the next start (in production the
// same thing a SIGKILL does, by the kernel) opens it.
func TestClosingTheStoreReleasesItsLock(t *testing.T) {
	path, now := storePath(t), time.Now()
	first := openStore(t, path, now)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second := openStore(t, path, now)
	_ = second.Close()
}

// The lock is not on the data file, which a compaction replaces by rename: a
// lock on the replaced file would leave the new one unlocked for a second
// process to take.
func TestTheLockOutlivesACompaction(t *testing.T) {
	path, now := storePath(t), time.Now()
	st := openStore(t, path, now)
	defer st.Close()
	if _, err := st.Compact([]Entry{entryFor("a", now)}); err != nil {
		t.Fatal(err)
	}
	// The lock is held by the open file the store keeps; a store that dropped
	// it would lose the lock to the garbage collector's cleanup of that file.
	for range 50 {
		runtime.GC()
		runtime.Gosched()
		if other, _, err := OpenStore(path, now); err == nil {
			_ = other.Close()
			t.Fatal("after a compaction and a garbage collection a second open of the store was allowed")
		}
	}
}

// A compaction while running writes exactly what it is given and nothing it
// replaced, so a reopen restores every live entry and none of the expired.
func TestTheStoreIsCompactedWhileRunningAndKeepsEveryLiveEntry(t *testing.T) {
	path, now := storePath(t), time.Now()
	st := openStore(t, path, now)
	l := New()
	for _, j := range []string{"a", "b", "c"} {
		e := entryFor(j, now)
		if err := l.Add(e); err != nil {
			t.Fatal(err)
		}
		if err := st.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Append(Entry{JTI: "gone", Expires: now.Add(-time.Second).Unix(), Actor: "a", Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	got, err := st.Compact(l.Snapshot(now))
	if err != nil {
		t.Fatal(err)
	}
	if got.Entries != 3 || got.Recovered {
		t.Fatalf("the compaction reported %+v, want 3 entries and no recovery", got)
	}
	_ = st.Close()
	raw, _ := os.ReadFile(path)
	if strings.Count(string(raw), "\n") != 3 || strings.Contains(string(raw), `"gone"`) {
		t.Fatalf("the compacted file is not exactly the live entries: %s", raw)
	}
	if r := reopen(t, path, now); !holds(r, now, "a", "b", "c") {
		t.Fatalf("a reopen after a compaction holds %v", jtis(r, now))
	}
}

// After a compaction the store appends to the file the path now names. An
// append handle left on the replaced file writes into a file nobody will ever
// read again: every revocation after the first compaction would be answered
// 200 and forgotten by the next restart.
func TestAWriteAfterACompactionReachesTheFileThePathNames(t *testing.T) {
	path, now := storePath(t), time.Now()
	st := openStore(t, path, now)
	if _, err := st.Compact([]Entry{entryFor("a", now)}); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(entryFor("after", now)); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if r := reopen(t, path, now); !holds(r, now, "a", "after") {
		t.Fatalf("a write after the compaction is not in the store: %v", jtis(r, now))
	}
}

// A store that refused one write refuses every later one (invariant 17), and
// a compaction that writes everything memory holds, the refused entry
// included, brings it back.
func TestAStoreThatRefusedAWriteRecoversAtTheNextCompaction(t *testing.T) {
	path, now := storePath(t), time.Now()
	st := openStore(t, path, now)
	good := st.f
	readOnly, err := os.Open(path) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	st.f = readOnly // the disk refuses, as a full one would
	refused := entryFor("refused", now)
	if err := st.Append(refused); err == nil {
		t.Fatal("control: a write the disk refused reported success")
	}
	st.f = good // the disk has room again
	if err := st.Append(entryFor("x", now)); err == nil {
		t.Fatal("control: a broken store took a write")
	}
	got, err := st.Compact([]Entry{refused})
	if err != nil {
		t.Fatalf("the compaction failed: %v", err)
	}
	if !got.Recovered {
		t.Fatalf("a compaction of a broken store did not report the recovery: %+v", got)
	}
	if err := st.Append(entryFor("later", now)); err != nil {
		t.Fatalf("after the compaction the store still refuses writes: %v", err)
	}
	_ = st.Close()
	_ = readOnly.Close()
	if r := reopen(t, path, now); !holds(r, now, "refused", "later") {
		t.Fatalf("after recovery the store holds %v; the refused entry and the later one must both be durable", jtis(r, now))
	}
}

// A compaction can fail at any step. Before the rename the old file stands
// whole and the store goes on appending to it; at the reopen after the rename
// the new file stands whole and the store refuses writes rather than appending
// to a file the path no longer names. Either way the error is returned and a
// reopen restores everything, and no temporary is left beside the store.
func TestACompactionThatFailsLeavesTheOldFileAndSaysSo(t *testing.T) {
	now := time.Now()
	for _, step := range []string{"create", "write", "flush", "sync", "close", "rename", "dirsync", "reopen"} {
		path := storePath(t)
		st := openStore(t, path, now)
		if err := st.Append(entryFor("a", now)); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(path)
		injected := errors.New("injected at " + step)
		st.fault = func(at string) error {
			if at == step {
				return injected
			}
			return nil
		}
		if _, err := st.Compact([]Entry{entryFor("a", now), entryFor("b", now)}); !errors.Is(err, injected) {
			t.Fatalf("%s: the compaction answered %v, want the failure", step, err)
		}
		st.fault = nil
		after, _ := os.ReadFile(path)
		appendErr := st.Append(entryFor("c", now))
		_ = st.Close()
		r := reopen(t, path, now)
		if step == "reopen" || step == "dirsync" {
			if appendErr == nil {
				t.Fatalf("%s: the store took a write after it lost its handle on the file", step)
			}
			if !holds(r, now, "a", "b") {
				t.Fatalf("%s: the new file does not hold the snapshot: %v", step, jtis(r, now))
			}
		} else {
			if !bytes.Equal(before, after) {
				t.Fatalf("%s: a failed compaction changed the old file:\nbefore %s\nafter  %s", step, before, after)
			}
			if appendErr != nil {
				t.Fatalf("%s: a compaction that failed before its rename broke the store: %v", step, appendErr)
			}
			if !holds(r, now, "a", "c") {
				t.Fatalf("%s: the old file lost a write: %v", step, jtis(r, now))
			}
		}
		left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".*compact*"))
		if len(left) != 0 {
			t.Fatalf("%s: a failed compaction left %v", step, left)
		}
	}
}

// A compaction that fails does not clear a store's refusal: only one that
// wrote everything memory holds may say the store takes writes again.
func TestAFailedCompactionDoesNotRecoverABrokenStore(t *testing.T) {
	path, now := storePath(t), time.Now()
	st := openStore(t, path, now)
	defer st.Close()
	good := st.f
	readOnly, err := os.Open(path) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	defer readOnly.Close()
	st.f = readOnly
	if err := st.Append(entryFor("refused", now)); err == nil {
		t.Fatal("control: a write the disk refused reported success")
	}
	st.f = good
	st.fault = func(at string) error {
		if at == "rename" {
			return errors.New("injected")
		}
		return nil
	}
	if _, err := st.Compact([]Entry{entryFor("refused", now)}); err == nil {
		t.Fatal("control: the injected failure did not fail the compaction")
	}
	st.fault = nil
	if err := st.Append(entryFor("later", now)); err == nil {
		t.Fatal("a failed compaction let a broken store take writes, so a torn line could sit in the middle of the file")
	}
	if !st.Due(0) {
		t.Fatal("a broken store is not due for a compaction, so it would stay broken until a restart")
	}
}

// A crash during a compaction leaves the old file, whole, and a temporary
// beside it cut at any byte. The next start reads the old file as if the
// compaction had never begun and removes the temporary.
func TestACompactionCutShortAtEveryByteLeavesTheOldFile(t *testing.T) {
	now := time.Now()
	old := line("a", now.Add(time.Hour).Unix()) + "\n" + line("b", now.Add(time.Hour).Unix()) + "\n"
	newer := line("a", now.Add(time.Hour).Unix()) + "\n" + line("b", now.Add(time.Hour).Unix()) + "\n" +
		line("c", now.Add(time.Hour).Unix()) + "\n"
	for cut := 0; cut <= len(newer); cut++ {
		path := storePath(t)
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".compact-123")
		if err := os.WriteFile(tmp, []byte(newer[:cut]), 0o600); err != nil {
			t.Fatal(err)
		}
		r := reopen(t, path, now)
		if got := jtis(r, now); len(got) != 2 || !holds(r, now, "a", "b") {
			t.Fatalf("cut at byte %d: the start loaded %v, want the old file's a and b", cut, got)
		}
		if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cut at byte %d: the start left the crashed compaction's temporary: %v", cut, err)
		}
	}
}

// The sweep removes this store's temporaries and nothing else in the
// directory: another store's file and its in-flight compaction are not ours.
func TestTheStartSweepsOnlyThisStoresTemporaries(t *testing.T) {
	path, now := storePath(t), time.Now()
	dir := filepath.Dir(path)
	ours := filepath.Join(dir, "."+filepath.Base(path)+".compact-1")
	theirs := filepath.Join(dir, ".other.ndjson.compact-1")
	for _, p := range []string{ours, theirs} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st := openStore(t, path, now)
	_ = st.Close()
	if _, err := os.Stat(ours); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the start left this store's temporary: %v", err)
	}
	if _, err := os.Stat(theirs); err != nil {
		t.Fatalf("the start removed another store's temporary: %v", err)
	}
}

// A compaction is due once the lines appended since the last rewrite reach the
// larger of CompactAfterLines and twice the live entries, once the file
// reaches CompactAfterBytes, and at once when the store has refused a write.
func TestACompactionIsDueAfterEnoughLinesOrBytesOrAFailedWrite(t *testing.T) {
	now := time.Now()
	st := openStore(t, storePath(t), now)
	defer st.Close()
	if st.Due(0) {
		t.Fatal("a fresh store is due")
	}
	for i := 0; i < CompactAfterLines-1; i++ {
		st.appended++
	}
	if st.Due(0) {
		t.Fatalf("due after %d lines, before %d", st.appended, CompactAfterLines)
	}
	st.appended++
	if !st.Due(0) {
		t.Fatalf("not due after %d lines", st.appended)
	}
	if st.Due(CompactAfterLines) {
		t.Fatalf("due after %d lines with %d live; twice the live entries is the bar", st.appended, CompactAfterLines)
	}
	st.appended = 2 * CompactAfterLines
	if !st.Due(CompactAfterLines) {
		t.Fatal("not due at twice the live entries")
	}
	if _, err := st.Compact(nil); err != nil {
		t.Fatal(err)
	}
	if st.Due(0) {
		t.Fatalf("still due after a compaction: %d lines, %d bytes", st.appended, st.size)
	}
	if err := st.Append(entryFor("one", now)); err != nil {
		t.Fatal(err)
	}
	if st.appended != 1 {
		t.Fatalf("one write counted as %d lines", st.appended)
	}

	big := openStore(t, storePath(t), now)
	defer big.Close()
	reason := strings.Repeat("r", 64<<10)
	for i := 0; i < 2*CompactAfterBytes/len(reason) && big.size < CompactAfterBytes; i++ {
		if big.Due(0) {
			t.Fatalf("due at %d bytes", big.size)
		}
		e := entryFor("j", now)
		e.Reason = reason
		if err := big.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if !big.Due(0) {
		t.Fatalf("not due at %d bytes", big.size)
	}

	broken := openStore(t, storePath(t), now)
	defer broken.Close()
	broken.broken = errors.New("refused")
	if !broken.Due(0) {
		t.Fatal("a broken store is not due")
	}
}

// What a running list snapshots is what a reopen of the compacted file
// restores: the active entries, each ban standing or not as it stands now, a
// ban whose revocation half expired, and a lifted ban as an ordinary subject
// revocation, never a ban again.
func TestTheSnapshotIsWhatAReopenRestores(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	l := New()
	other := "agent://acme.example/agents/other"
	lifted := "agent://acme.example/agents/lifted"
	restored := "agent://acme.example/agents/restored"
	add := func(e Entry) {
		t.Helper()
		if err := l.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	add(entryFor("live", now))
	add(Entry{JTI: "expired", Expires: now.Add(-time.Second).Unix(), Actor: "a", Reason: "r"})
	add(banEntry(now))
	second := banEntry(now)
	second.Reason, second.Expires = "banned again", now.Add(2*time.Hour).Unix()
	add(second)
	add(Entry{Subject: lifted, IssuedBefore: now.Unix(), Expires: now.Add(time.Hour).Unix(), Actor: "a", Reason: "r", Ban: true})
	l.Lift(lifted)
	add(Entry{Subject: restored, IssuedBefore: now.Add(-2 * time.Hour).Unix(), Expires: now.Add(-time.Hour).Unix(), Actor: "a", Reason: "r", Ban: true})
	add(Entry{Subject: other, IssuedBefore: now.Unix(), Expires: now.Add(time.Hour).Unix(), Actor: "a", Reason: "r"})

	snap := l.Snapshot(now)
	bansOf := 0
	for _, e := range snap {
		if e.Ban && e.Subject == agent {
			bansOf++
		}
	}
	if bansOf != 1 {
		t.Fatalf("the snapshot carries %d ban lines for %s, want one: the order a reopen reads two in must not decide which stands", bansOf, agent)
	}
	path := storePath(t)
	st := openStore(t, path, now)
	if _, err := st.Compact(snap); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	r, _ := reopenAll(t, path, now)
	if !holds(r, now, "live") || len(jtis(r, now)) != 1 {
		t.Fatalf("the reopened list holds %v, want only the live jti", jtis(r, now))
	}
	bans := map[string]Entry{}
	for _, b := range r.Bans() {
		bans[b.Subject] = b
	}
	if len(bans) != 2 || bans[agent] != second || bans[restored].Subject != restored {
		t.Fatalf("the reopened bans are %+v, want the later ban of %s and the standing ban of %s", bans, agent, restored)
	}
	for _, s := range []string{agent, lifted, other} {
		if _, ok := r.RevokedAny("", []string{s}, now.Unix(), now); !ok {
			t.Errorf("the reopened list no longer revokes %s", s)
		}
	}
	if _, ok := r.Banned([]string{lifted}); ok {
		t.Fatal("the snapshot brought a lifted ban back")
	}
}

// A ban stands in memory until it is lifted, whether or not its list entry is
// still there: a reader that asked the list a second later than the
// compaction's clock (a door polling, an exchange) pruned the entry first, or
// the clock stepped back. The snapshot keeps every ban memory holds, so the
// compaction cannot erase from disk a ban this process still enforces.
func TestASnapshotKeepsABanWhoseEntryAReaderPrunedFirst(t *testing.T) {
	l := NewWithClock(func() time.Time { return time.Unix(50, 0) })
	ban := Entry{Subject: agent, IssuedBefore: 50, Expires: 100, Actor: "op", Reason: "r", Ban: true}
	if err := l.Add(ban); err != nil {
		t.Fatal(err)
	}
	_ = l.Active(time.Unix(100, 0)) // a poll in second 100
	snap := l.Snapshot(time.Unix(99, 0))
	if _, banned := l.Banned([]string{agent}); !banned {
		t.Fatal("control: memory no longer bans")
	}
	found := false
	for _, e := range snap {
		if e.Ban && e.Subject == agent {
			found = true
		}
	}
	if !found {
		t.Fatalf("the snapshot has no ban line while memory still bans: %+v", snap)
	}
	path := storePath(t)
	st := openStore(t, path, time.Unix(99, 0))
	if _, err := st.Compact(snap); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	r, _ := reopenAll(t, path, time.Unix(101, 0))
	if _, banned := r.Banned([]string{agent}); !banned {
		t.Fatal("after the compaction and a restart the banned agent is no longer banned")
	}
}

// A store closed takes no compaction, broken or not: the lock that made the
// file this process's own is gone, and the next owner may hold it now.
func TestAClosedStoreIsNeverCompactedEvenWhenBroken(t *testing.T) {
	path, now := storePath(t), time.Now()
	st := openStore(t, path, now)
	good := st.f
	readOnly, err := os.Open(path) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	defer readOnly.Close()
	st.f = readOnly
	if err := st.Append(entryFor("refused", now)); err == nil {
		t.Fatal("control: a write the disk refused reported success")
	}
	st.f = good
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	next := openStore(t, path, now)
	defer next.Close()
	if err := next.Append(entryFor("theirs", now)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if _, err := st.Compact([]Entry{entryFor("mine", now)}); err == nil {
		t.Fatal("a closed store compacted a file the next owner holds")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatalf("a closed store changed the next owner's file:\nbefore %s\nafter  %s", before, after)
	}
}

// The byte bar is measured from the size the last rewrite left: a live set
// that is itself larger than CompactAfterBytes does not make every pass rewrite
// the whole file, which would hold the lock every revocation waits on.
func TestALargeLiveSetIsNotDueAgainRightAfterItsCompaction(t *testing.T) {
	now := time.Now()
	st := openStore(t, storePath(t), now)
	defer st.Close()
	reason := strings.Repeat("r", 64<<10)
	var live []Entry
	for i := 0; len(live)*len(reason) < CompactAfterBytes+len(reason); i++ {
		e := entryFor("j"+strconv.Itoa(i), now)
		e.Reason = reason
		live = append(live, e)
	}
	if _, err := st.Compact(live); err != nil {
		t.Fatal(err)
	}
	if st.Due(len(live)) {
		t.Fatalf("a store just compacted to %d bytes of live entries is due again", st.size)
	}
	for i := 0; i < 2*len(live) && !st.Due(len(live)); i++ {
		e := entryFor("more"+strconv.Itoa(i), now)
		e.Reason = reason
		if err := st.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if !st.Due(len(live)) {
		t.Fatalf("not due at %d bytes after a rewrite to the live set", st.size)
	}
}

// A lock file removed or replaced while the store runs no longer excludes a
// second process: the store says so, so the watcher can.
func TestARemovedLockFileIsNoticed(t *testing.T) {
	path, now := storePath(t), time.Now()
	st := openStore(t, path, now)
	defer st.Close()
	if err := st.LockIntact(); err != nil {
		t.Fatalf("control: a lock in place is reported broken: %v", err)
	}
	if err := os.Remove(path + ".lock"); err != nil {
		t.Fatal(err)
	}
	if err := st.LockIntact(); err == nil {
		t.Fatal("a removed lock file was not noticed")
	}
}
