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
// FIFO, a device), a file its group or others can read or write (the journal
// names people, systems and incidents, the reason invariant 21 keeps them off
// the public list), and a journal another process holds (an exclusive flock on
// the file itself, held for the life of the process: the journal is never
// replaced by rename, so the lock cannot be left on a file the path no longer
// names). A new file's directory is synced, so the first line is not lost to a
// crash that forgets the file. A last line that does not end in a newline is
// cut off and reported (Opened.TornTail).
func Open(path string) (*Journal, Opened, error) {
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
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- the operator-supplied path, checked above and below
	if err != nil {
		return nil, got, fmt.Errorf("%s: opening %s: %w", Var, path, err)
	}
	held, err := f.Stat()
	if err == nil {
		err = usable(path, held)
	}
	if err == nil {
		// What was opened is what the path names now: not a symlink swapped in
		// between the check and the open.
		var now os.FileInfo
		if now, err = os.Lstat(path); err == nil && !os.SameFile(held, now) {
			err = fmt.Errorf("%s %s was replaced while it was being opened", Var, path)
		}
		if err == nil && !got.Created && !os.SameFile(before, held) {
			err = fmt.Errorf("%s %s was replaced while it was being opened", Var, path)
		}
	}
	if err == nil {
		err = lock(f, path)
	}
	if err == nil {
		got.TornTail, err = cutTornTail(f, held.Size())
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
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s %s is mode %o: it names who revoked whom and why, so only this service may read "+
			"or write it (mode 600)", Var, path, perm)
	}
	return nil
}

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
