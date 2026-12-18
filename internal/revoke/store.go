package revoke

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Store keeps the revocation list on disk, so a restart cannot make a revoked
// token live again.
//
// It is operational state, not evidence. The evidence is the delegation_revoked
// event, where SPEC 6.1 lets one be filed, and the log line every revocation
// writes. What this file adds is the one property the list lacked: a restart
// that forgets would reopen the incident the revocation closed.
type Store struct {
	mu   sync.Mutex
	path string
	f    *os.File
	// lock holds the exclusive lock on path+".lock" for the life of the
	// process (invariant 38). It is a file of its own because the data file is
	// replaced by rename on every compaction, and a lock on the replaced file
	// would leave the new one free for a second process to take.
	lock *os.File
	// broken is set by the first failed write. From then on every write is
	// refused, so a partial line can only ever be the LAST line, which is the
	// one shape OpenStore knows how to discard. A compaction that succeeds
	// clears it, because it writes everything memory holds (invariant 17).
	broken error
	// appended and size are the lines written since the last rewrite and the
	// file's length, which decide when a compaction is due.
	appended int
	size     int64
	// base is the file's length right after the last rewrite: the byte bar is
	// measured from it, so a live set larger than CompactAfterBytes is not due
	// again at every pass.
	base int64
	// fault, when set (tests only), is asked before each step of a compaction
	// and fails that step with what it returns.
	fault func(step string) error
}

// Compacted is what one compaction did, for the log line.
type Compacted struct {
	// Entries is how many lines the store holds now.
	Entries int
	// Recovered is true when the store had refused a write before this
	// compaction and takes writes again after it.
	Recovered bool
}

// CompactAfterLines and CompactAfterBytes are when a compaction is due: once
// the lines appended since the last rewrite reach the larger of
// CompactAfterLines and twice the live entries, or the file reaches the larger
// of CompactAfterBytes and twice what the last rewrite left. The list itself holds at most MaxEntries for at most an
// hour each, so the file a running service keeps stays within a small multiple
// of what it holds in memory.
const (
	CompactAfterLines = 1000
	CompactAfterBytes = 4 << 20
)

// ErrStoreInUse is why OpenStore refuses a store another process holds.
var ErrStoreInUse = errors.New("the revocation store is held by another process")

// Loaded is what OpenStore found, for the startup log line.
type Loaded struct {
	Active   []Entry
	Expired  int
	TornTail bool
	// Standing is every ban whose revocation half has expired while the ban
	// itself still stands (invariant 25): it carries no list entry, and the
	// startup restores it into the list's bans all the same.
	Standing []Entry
}

// OpenStore reads every entry at path, keeps the ones still load-bearing at
// now, rewrites the file with only those, and returns a Store that appends.
//
// It first takes the store's lock (invariant 38): one process owns a store for
// its life, and a second one refuses to start, naming the path, before it has
// read or rewritten anything. Two processes on one store would each answer for
// revocations the other cannot see, and the doors polling them through one
// address would alternate between two lists. The lock is the kernel's, so a
// process that dies, SIGKILL included, releases it.
//
// A line that does not parse, or that names nobody, refuses the start: a store
// this process cannot read completely may be hiding a revocation, and starting
// without it would un-revoke. The one exception is the LAST line of a file
// that does not end in a newline: that is a write that died before its fsync
// returned, so no caller was ever told it was durable.
func OpenStore(path string, now time.Time) (*Store, Loaded, error) {
	lock, err := lockStore(path)
	if err != nil {
		return nil, Loaded{}, err
	}
	st, got, err := openLocked(path, now)
	if err != nil {
		_ = lock.Close()
		return nil, got, err
	}
	st.lock = lock
	return st, got, nil
}

func openLocked(path string, now time.Time) (*Store, Loaded, error) {
	var got Loaded
	sweepTemps(path)
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path, read once at startup
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, got, fmt.Errorf("reading VOUCHRYX_REVOCATIONS_PATH at %s: %w", path, err)
	}
	lines := bytes.Split(raw, []byte("\n"))
	// Bans by subject, in file order: a later ban replaces an earlier one and
	// a lift removes it. Applied as the file is read, so the file's own order
	// is the history and compaction keeps only its result.
	bans := map[string]Entry{}
	for i, l := range lines {
		if len(bytes.TrimSpace(l)) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(l, &e); err != nil {
			if i == len(lines)-1 {
				got.TornTail = true
				continue
			}
			return nil, got, fmt.Errorf("VOUCHRYX_REVOCATIONS_PATH %s line %d is not a revocation, "+
				"and starting without it could un-revoke a token: %w", path, i+1, err)
		}
		if !whole(e) {
			return nil, got, fmt.Errorf("VOUCHRYX_REVOCATIONS_PATH %s line %d names no token or subject, "+
				"or no actor, reason or expiry, or is a ban or a lift of a shape this service never writes", path, i+1)
		}
		if e.Lift {
			// The ban ends; its revocation half, if still active, stays as an
			// ordinary subject entry, because a lift never un-revokes.
			delete(bans, e.Subject)
			for j := range got.Active {
				if got.Active[j].Subject == e.Subject {
					got.Active[j].Ban = false
				}
			}
			continue
		}
		if e.Ban {
			bans[e.Subject] = e
		}
		if e.Expires <= now.Unix() {
			if !e.Ban {
				got.Expired++
			}
			continue
		}
		got.Active = append(got.Active, e)
	}
	// A ban still standing whose own line is not in Active (its revocation
	// half expired) is Standing. One whose ban was replaced by a later ban of
	// the same subject keeps only the later one.
	for j := range got.Active {
		if got.Active[j].Ban {
			if b, ok := bans[got.Active[j].Subject]; !ok || b != got.Active[j] {
				got.Active[j].Ban = false
			}
		}
	}
	for _, b := range bans {
		if b.Expires <= now.Unix() {
			got.Standing = append(got.Standing, b)
		}
	}
	sort.Slice(got.Standing, func(i, j int) bool { return got.Standing[i].Subject < got.Standing[j].Subject })
	// The start's directory sync is best effort (rewrite's doc says why); a
	// compaction while running is not.
	size, err := rewrite(path, append(append([]Entry{}, got.Active...), got.Standing...), nil, false)
	if err != nil {
		return nil, got, err
	}
	f, err := openAppend(path)
	if err != nil {
		return nil, got, err
	}
	return &Store{path: path, f: f, size: size, base: size}, got, nil
}

func openAppend(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- the same operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("opening VOUCHRYX_REVOCATIONS_PATH at %s: %w", path, err)
	}
	return f, nil
}

// tempPrefix names this store's own compaction temporaries, so a sweep never
// touches another store's file in the same directory.
func tempPrefix(path string) string { return "." + filepath.Base(path) + ".compact-" }

// sweepTemps removes what a compaction cut short by a crash left beside the
// store: a temporary the rename never reached. The store itself is whole (the
// rename is the last step), so nothing in a temporary was ever a write a caller
// was told about. Best effort: a temporary that stays is disk, not state.
func sweepTemps(path string) {
	dir, prefix := filepath.Dir(path), tempPrefix(path)
	names, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, n := range names {
		if strings.HasPrefix(n.Name(), prefix) {
			_ = os.Remove(filepath.Join(dir, n.Name()))
		}
	}
}

// whole is the shape revokeHandler always writes: a token or a subject (a
// subject with its moment), an actor, a reason and an expiry. A ban is a
// subject entry with its moment and no token; a lift names a subject, an
// actor and a reason, and neither a token nor a moment.
func whole(e Entry) bool {
	if e.Actor == "" || e.Reason == "" {
		return false
	}
	switch {
	case e.Lift:
		return !e.Ban && e.JTI == "" && e.Subject != "" && e.IssuedBefore == 0
	case e.Ban:
		return e.JTI == "" && e.Subject != "" && e.IssuedBefore > 0 && e.Expires > 0
	}
	if e.Expires <= 0 {
		return false
	}
	if e.JTI != "" {
		return true
	}
	return e.Subject != "" && e.IssuedBefore > 0
}

// Append writes one entry and returns only after the bytes reached the disk.
// The handler answers 200 after this returns and not before, which is what
// makes "the caller was told" and "the line is whole" the same fact.
func (s *Store) Append(e Entry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return s.broken
	}
	if _, err := s.f.Write(append(b, '\n')); err != nil {
		s.broken = fmt.Errorf("the revocation store stopped taking writes after: %w", err)
		return s.broken
	}
	if err := s.f.Sync(); err != nil {
		s.broken = fmt.Errorf("the revocation store stopped taking writes after: %w", err)
		return s.broken
	}
	s.appended++
	s.size += int64(len(b) + 1)
	return nil
}

// Due reports whether the store should be compacted now, with live entries
// held in memory: the lines appended since the last rewrite reach the larger
// of CompactAfterLines and twice live, or the file reaches the larger of
// CompactAfterBytes and twice its length after the last rewrite, or the store
// has refused a write and only a compaction brings it back. A closed store is
// never due.
func (s *Store) Due(live int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if errors.Is(s.broken, errStoreClosed) {
		return false
	}
	return s.broken != nil || s.appended >= max(CompactAfterLines, 2*live) || s.size >= max(CompactAfterBytes, 2*s.base)
}

// Compact replaces the file with exactly entries, which the caller takes from
// memory (List.Snapshot) while holding whatever orders its writes against
// this, and goes on appending to the new file.
//
// It writes a temporary beside the file, syncs it and renames it over the file,
// so a crash leaves the old file or the new one, whole. A failure before the
// rename leaves the old file and the store as they were. After the rename the
// handle this store held names a file the path no longer does, so it is
// reopened; if that fails, or the directory holding the new name cannot be
// synced, the store refuses every later write rather than appending to a file
// no restart will read or that a crash could still undo, and the next
// compaction brings it back. A compaction that succeeds clears a refusal (invariant 17): it wrote
// everything memory holds, the entries the disk had refused included.
func (s *Store) Compact(entries []Entry) (Compacted, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if errors.Is(s.broken, errStoreClosed) {
		return Compacted{}, s.broken
	}
	wasBroken := s.broken != nil
	size, err := rewrite(s.path, entries, s.fault, true)
	if errors.Is(err, errAfterRename) {
		// The new file is in place and the old handle names a file the path no
		// longer does; a crash could still bring the old name back.
		if s.f != nil {
			_ = s.f.Close()
			s.f = nil
		}
		s.broken = fmt.Errorf("the revocation store stopped taking writes after a compaction could not sync its directory: %w", err)
		return Compacted{}, s.broken
	}
	if err != nil {
		return Compacted{}, err
	}
	if s.f != nil {
		_ = s.f.Close()
		s.f = nil
	}
	err = s.step("reopen")
	var f *os.File
	if err == nil {
		f, err = openAppend(s.path)
	}
	if err != nil {
		s.broken = fmt.Errorf("the revocation store stopped taking writes after a compaction could not reopen it: %w", err)
		return Compacted{}, s.broken
	}
	s.f, s.broken, s.appended, s.size, s.base = f, nil, 0, size, size
	return Compacted{Entries: len(entries), Recovered: wasBroken}, nil
}

// step asks the test seam about one step of a compaction.
func (s *Store) step(name string) error {
	if s.fault == nil {
		return nil
	}
	return s.fault(name)
}

// LockIntact reports whether the lock file this store holds is still the one
// at its path. A lock file removed or replaced while the store runs excludes
// nobody: a second process would create a new one and lock that. The watcher
// asks at every pass and says so loudly; the store goes on, because refusing
// revocations here would not stop the other process from taking them.
func (s *Store) LockIntact() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lp := s.path + ".lock"
	if s.lock == nil {
		return fmt.Errorf("the revocation store holds no lock on %s", lp)
	}
	held, err := s.lock.Stat()
	if err != nil {
		return fmt.Errorf("the revocation store cannot read its lock %s: %w", lp, err)
	}
	there, err := os.Stat(lp)
	if err != nil {
		return fmt.Errorf("the lock %s this process holds is gone, so a second process could start on %s: %w", lp, s.path, err)
	}
	if !os.SameFile(held, there) {
		return fmt.Errorf("the lock %s was replaced, so a second process could start on %s", lp, s.path)
	}
	return nil
}

// Close releases the file and the store's lock. A store closed takes no
// write and no compaction: the lock that made the file this process's own is
// gone.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if s.f != nil {
		err = s.f.Close()
		s.f = nil
	}
	if s.lock != nil {
		if lerr := s.lock.Close(); err == nil {
			err = lerr
		}
		s.lock = nil
	}
	if s.broken == nil || errors.Is(s.broken, errStoreClosed) {
		s.broken = errStoreClosed
	} else {
		s.broken = fmt.Errorf("%w (it had refused a write: %v)", errStoreClosed, s.broken)
	}
	return err
}

var (
	errStoreClosed = errors.New("the revocation store is closed")
	// errAfterRename marks a rewrite that failed after its rename: the new
	// file is in place, and only its directory entry is not known durable.
	errAfterRename = errors.New("after the rename")
)

// rewrite replaces the file with exactly these entries: a temporary file in the
// same directory, synced, then renamed over the old one, so a crash leaves the
// old file or the new one and never half of either.
//
// It answers the new file's length. fault, when set (tests only), is asked
// before each step and fails it with what it returns. With strictDir, a
// directory that cannot be synced after the rename fails the rewrite, marked
// errAfterRename; without it (the start) the sync is best effort.
func rewrite(path string, entries []Entry, fault func(string) error, strictDir bool) (int64, error) {
	step := func(name string) error {
		if fault == nil {
			return nil
		}
		return fault(name)
	}
	dir := filepath.Dir(path)
	if err := step("create"); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(dir, tempPrefix(path)+"*")
	if err != nil {
		return 0, fmt.Errorf("compacting VOUCHRYX_REVOCATIONS_PATH in %s: %w", dir, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // fails harmlessly once renamed
	w := bufio.NewWriter(tmp)
	var size int64
	if err := step("write"); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	for _, e := range entries {
		b, err := json.Marshal(e)
		if err != nil {
			_ = tmp.Close()
			return 0, err
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			_ = tmp.Close()
			return 0, err
		}
		size += int64(len(b) + 1)
	}
	if err := step("flush"); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := w.Flush(); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := step("sync"); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := step("close"); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := step("rename"); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return 0, fmt.Errorf("compacting VOUCHRYX_REVOCATIONS_PATH at %s: %w", path, err)
	}
	// At the start, best effort, on purpose: the rename is atomic and both files
	// were synced, so if the directory entry is lost in a crash right now what
	// remains is the previous file, which holds every entry this one does plus
	// expired ones, and some platforms refuse fsync on a directory. While
	// running it is not: the new file may hold entries the disk had refused and
	// that a caller is told are now durable, which a lost rename would undo.
	err = step("dirsync")
	if err == nil {
		var d *os.File
		if d, err = os.Open(dir); err == nil { // #nosec G304 -- the directory of the operator-supplied path
			err = d.Sync()
			_ = d.Close()
		}
	}
	if err != nil && strictDir {
		return size, fmt.Errorf("compacting VOUCHRYX_REVOCATIONS_PATH at %s, syncing %s %w: %w", path, dir, errAfterRename, err)
	}
	return size, nil
}
