// Package audit keeps the record of every action that ends or restores an
// authority (CLAUDE.md invariant 39): an operator's revoke, ban and lift, and
// the revocation of an agent taken out of the configuration (invariant 35).
//
// The revocation store is operational state: a compaction deletes what has
// expired, and a lift leaves no line behind once compacted. The event stream
// files only what an agent did (SPEC 6.1), so a revocation by jti, a ban of a
// person and every lift reach it never. This file is what outlives both: an
// append-only NDJSON journal, one line per action, synced before the action is
// answered, never compacted and never served.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Var names the setting the journal's path is read from.
const Var = "VOUCHRYX_AUDIT_PATH"

// Schema is on every line, so a reader can tell this record from any other
// NDJSON a deployment keeps beside it, and a later shape from this one.
const Schema = "vouchryx/audit/v1"

// The actions a line records.
const (
	ActionRevoke       = "revoke"
	ActionBan          = "ban"
	ActionLift         = "lift"
	ActionAgentRemoved = "agent_removed"
	// ActionPeerRevoked is a peer site's subject revocation mirrored onto the
	// agent bound to it here (invariant 37); its Actor names the peer.
	ActionPeerRevoked = "peer_revoked"
)

// The outcomes a line records. Applied changed what the list or the ban set
// holds; refused changed nothing and says why in Refusal.
const (
	Applied = "applied"
	Refused = "refused"
)

// Record is one line of the journal. It names the credential that acted by
// its fingerprint (Key, "key:" and 12 hex characters of its SHA-256), never
// the credential itself; an automatic action has no key and names its
// configuration in Actor.
type Record struct {
	Schema       string `json:"schema"`
	TS           string `json:"ts"`
	Action       string `json:"action"`
	Outcome      string `json:"outcome"`
	Refusal      string `json:"refusal,omitempty"`
	JTI          string `json:"jti,omitempty"`
	Subject      string `json:"subject,omitempty"`
	Actor        string `json:"actor,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Key          string `json:"key,omitempty"`
	IssuedBefore int64  `json:"issued_before,omitempty"`
	Expires      int64  `json:"expires,omitempty"`
	// Durable is whether the revocation store took the action: a restart
	// keeps it in force. The journal line itself is durable once Append
	// returns nil, whatever this says.
	Durable bool `json:"durable"`
}

// ErrInUse is why Open refuses a journal another process holds.
var ErrInUse = errors.New("the audit journal is held by another process")

// Opened is what Open found, for the startup log line.
type Opened struct {
	// TornTail is true when the last line did not end in a newline: a write
	// that died before its sync returned, so no caller was told it was kept.
	// Open cut it off, so every line of the file is whole.
	TornTail bool
	// Created is true when the file did not exist before this start.
	Created bool
	// GroupAccess is true when the file's group may read or write it. Allowed,
	// because a volume mounted with a group (a Kubernetes fsGroup) adds those
	// bits to every file on it, and said at startup, because the journal names
	// people and incidents.
	GroupAccess bool
}

// Journal appends records to the file and syncs each one before it returns.
type Journal struct {
	mu   sync.Mutex
	path string
	f    *os.File
	// broken is set by the first failed write. From then on every write is
	// refused, so a partial line can only ever be the LAST line, which is the
	// one shape Open knows how to cut off. Nothing clears it but a restart:
	// the journal is never rewritten, so there is no compaction to bring it
	// back the way the store's is brought back.
	broken error
	// fault, when set (tests only), is asked before each step of an append
	// and fails that step with what it returns.
	fault func(step string) error
}

// Open opens the journal at path for appending, creating it with mode 600.
//
// It refuses a path that is not a regular file (a symlink, a directory, a
// FIFO, a device), a file others can read or write or that this process's user
// does not own, a directory others can write without the sticky bit (whoever
// can write the directory can put another file in the journal's place), a
// file that is one of owned (the other files this service reads or writes, by
// the setting that names them, compared as files and not as spellings: a
// symlinked directory, a relative path or a hard link name the same file), and
// a journal another process holds (an exclusive flock on the file itself, held
// for the life of the process: the journal is never replaced by rename, so the
// lock cannot be left on a file the path no longer names). Group access is
// allowed and reported (Opened.GroupAccess). A new file's directory is synced,
// so the first line is not lost to a crash that forgets the file. A last line
// that does not end in a newline is cut off and reported (Opened.TornTail),
// read only once the lock is held, so a previous owner's last write is whole.
func Open(path string, owned map[string]string) (*Journal, Opened, error) {
	var got Opened
	if path == "" {
		return nil, got, fmt.Errorf("%s is empty", Var)
	}
	before, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		got.Created = true
	case err != nil:
		return nil, got, fmt.Errorf("%s %s: %w", Var, path, err)
	default:
		if err := usable(path, before); err != nil {
			return nil, got, err
		}
	}
	if err := dirUsable(filepath.Dir(path)); err != nil {
		return nil, got, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE|noFollow, 0o600) // #nosec G304 -- the operator-supplied path, checked above and below
	if err != nil {
		return nil, got, fmt.Errorf("%s: opening %s: %w", Var, path, err)
	}
	if afterOpen != nil {
		afterOpen()
	}
	held, err := f.Stat()
	if err == nil {
		err = usable(path, held)
	}
	if err == nil {
		// What was opened is what the path names now: not a file swapped in
		// between the check and the open.
		err = sameAsPath(held, path)
	}
	if err == nil && !got.Created && !os.SameFile(before, held) {
		err = fmt.Errorf("%s %s was replaced while it was being opened", Var, path)
	}
	if err == nil {
		err = notOwned(path, held, owned)
	}
	if err == nil && beforeLock != nil {
		beforeLock()
	}
	if err == nil {
		err = lock(f, path)
	}
	if err == nil {
		// The size is read under the lock: a previous owner that appended
		// between an earlier stat and the lock has finished by now.
		held, err = f.Stat()
	}
	if err == nil {
		got.TornTail, err = cutTornTail(f, held.Size())
	}
	if err == nil {
		got.GroupAccess = held.Mode().Perm()&0o070 != 0
	}
	if err == nil && got.Created {
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		_ = f.Close()
		return nil, got, err
	}
	return &Journal{path: path, f: f}, got, nil
}

// usable is the open-time check on what the path names.
func usable(path string, fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s %s is not a regular file (a symlink, a directory or a device is refused): "+
			"the journal is a file this service owns", Var, path)
	}
	if perm := fi.Mode().Perm(); perm&0o007 != 0 {
		return fmt.Errorf("%s %s is mode %o: it names who revoked whom and why, so others may neither read "+
			"nor write it (mode 600, or 660 on a volume mounted with a group)", Var, path, perm)
	}
	if !ownedByThisUser(fi) {
		return fmt.Errorf("%s %s belongs to another user: the journal is a file this service owns", Var, path)
	}
	return nil
}

// dirUsable refuses a directory others can write without the sticky bit:
// whoever can write it can rename another file into the journal's place.
func dirUsable(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("%s: the directory %s: %w", Var, dir, err)
	}
	if m := fi.Mode(); m.Perm()&0o002 != 0 && m&os.ModeSticky == 0 {
		return fmt.Errorf("%s: the directory %s is mode %o: others can write it, so others could put another "+
			"file where the journal is", Var, dir, m.Perm())
	}
	return nil
}

// sameAsPath answers nil when path still names the file held is: not removed,
// not renamed away, not replaced. A journal that is no longer the file its
// path names is no record anybody will find.
func sameAsPath(held os.FileInfo, path string) error {
	now, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%s %s is no longer the file this service writes: %w", Var, path, err)
	}
	if !os.SameFile(held, now) {
		return fmt.Errorf("%s %s is no longer the file this service writes: it was replaced", Var, path)
	}
	return nil
}

// notOwned refuses a journal that is another file this service owns, whatever
// path spells it: compared as files, so a symlinked directory, a relative path
// and a hard link are all the file they name. A file that does not exist yet
// is the setting's own path check (internal/config).
func notOwned(path string, held os.FileInfo, owned map[string]string) error {
	names := make([]string, 0, len(owned))
	for name := range owned {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		other, err := os.Stat(owned[name])
		if err != nil {
			continue
		}
		if os.SameFile(held, other) {
			return fmt.Errorf("%s %s is the same file as %s (%s): the journal is a file of its own", Var, path, name, owned[name])
		}
	}
	return nil
}

// afterOpen, when set (tests only), runs between the open and the checks on
// what was opened, so a test can swap the file in that window.
var afterOpen func()

// beforeLock, when set (tests only), runs just before the lock is taken, so a
// test can be the previous owner finishing a write in that window.
var beforeLock func()

// cutTornTail truncates the file after its last newline when it does not end
// in one, and answers whether it did.
func cutTornTail(f *os.File, size int64) (bool, error) {
	if size == 0 {
		return false, nil
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, size-1); err != nil {
		return false, fmt.Errorf("%s: reading the end of %s: %w", Var, f.Name(), err)
	}
	if last[0] == '\n' {
		return false, nil
	}
	keep, err := afterLastNewline(f, size)
	if err != nil {
		return false, err
	}
	if err := f.Truncate(keep); err != nil {
		return false, fmt.Errorf("%s: cutting the half-written last line of %s: %w", Var, f.Name(), err)
	}
	if err := f.Sync(); err != nil {
		return false, fmt.Errorf("%s: syncing %s: %w", Var, f.Name(), err)
	}
	return true, nil
}

// afterLastNewline answers the offset just past the last newline before size,
// or 0 when there is none.
func afterLastNewline(f *os.File, size int64) (int64, error) {
	const chunk = 64 << 10
	buf := make([]byte, chunk)
	end := size
	for end > 0 {
		start := max(end-chunk, 0)
		n, err := f.ReadAt(buf[:end-start], start)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, fmt.Errorf("%s: reading %s: %w", Var, f.Name(), err)
		}
		for i := n - 1; i >= 0; i-- {
			if buf[i] == '\n' {
				return start + int64(i) + 1, nil
			}
		}
		end = start
	}
	return 0, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the directory of the operator-supplied path
	if err != nil {
		return fmt.Errorf("%s: opening the directory %s: %w", Var, dir, err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("%s: syncing the directory %s: %w", Var, dir, err)
	}
	return nil
}

// Append writes one record and returns only after it reached the disk. The
// first write that fails breaks the journal: every later Append returns that
// failure without writing, so a torn line is always the last one.
func (j *Journal) Append(r Record) error {
	r.Schema = Schema
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken != nil {
		return j.broken
	}
	if j.f == nil {
		return errClosed
	}
	// The path still names this file: a journal removed or rotated away while
	// this runs would take every later line where nobody reads it, and answer
	// success for a lift nobody can find. Breaks the journal like any failed
	// write, so the lift that follows is refused (invariant 39).
	held, err := j.f.Stat()
	if err == nil {
		err = sameAsPath(held, j.path)
	}
	if err != nil {
		j.broken = fmt.Errorf("the audit journal stopped taking writes after: %w", err)
		return j.broken
	}
	if err := j.step("write"); err != nil {
		j.broken = fmt.Errorf("the audit journal stopped taking writes after: %w", err)
		return j.broken
	}
	if _, err := j.f.Write(append(b, '\n')); err != nil {
		j.broken = fmt.Errorf("the audit journal stopped taking writes after: %w", err)
		return j.broken
	}
	if err := j.step("sync"); err != nil {
		j.broken = fmt.Errorf("the audit journal stopped taking writes after: %w", err)
		return j.broken
	}
	if err := j.f.Sync(); err != nil {
		j.broken = fmt.Errorf("the audit journal stopped taking writes after: %w", err)
		return j.broken
	}
	return nil
}

// Broken answers why the journal takes no more writes, or nil.
func (j *Journal) Broken() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.broken != nil {
		return j.broken
	}
	if j.f == nil {
		return errClosed
	}
	return nil
}

// Close releases the file and its lock; a closed journal takes no write.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil {
		return nil
	}
	err := j.f.Close()
	j.f = nil
	return err
}

func (j *Journal) step(name string) error {
	if j.fault == nil {
		return nil
	}
	return j.fault(name)
}

var errClosed = errors.New("the audit journal is closed")
