// Package peerlist holds a peer site's signed revocation list (CLAUDE.md
// invariant 36): read from a file a keyless carrier writes (`vouchryx
// peer-sync`), verified with the peer's key set this site already pins for the
// peer's assertions, and judged by the moment the peer signed, never by the
// moment a carrier delivered it.
//
// # Why a file, and why the carrier is trusted with nothing
//
// This service fetches nothing over the network, for the reason invariant 29
// gives for key sets: an outbound route from the process that holds the
// signing key, and an availability dependency on every peer in the request
// path. The carrier fetches instead, and it can only withhold a list (the held
// one ages from its own signed `as_of` into a refusal) or hand over an older
// signed one (refused as backwards while a newer one is held; after this
// process restarts nothing is held, so an older list within the minute is taken
// until the newer one arrives, the same bound as withholding). It cannot remove
// an entry, because the signature is the peer's.
//
// # A list this site cannot vouch for refuses
//
// A peer's agent is refused while the list held for its site is older than
// MaxAge, or while none has ever verified: a miss on a list nobody can vouch
// for is not "not revoked". A hit refuses at any age, because nothing
// un-revokes a token. This site's own agents never ask a peer's list.
package peerlist

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
)

// MaxAge is how old, from the peer's own signed `as_of`, a held list may be
// and still answer a miss. The default every door in the estate polls with
// (agent-stack-go's DefaultRevocationMaxAge): a fifth of an agent token's life.
const MaxAge = delegation.DefaultRevocationMaxAge

// MaxFileBytes caps what is read from the file, the cap the verifier applies to
// a signed list; one byte more is read so an oversized file is refused as such.
const MaxFileBytes = delegation.MaxSnapshotBytes

// List is one peer's signed revocation list and the file it is read from.
// Safe for concurrent use: the watcher reads the file while requests check.
type List struct {
	Iss, Path string

	revs *delegation.Revocations

	mu      sync.Mutex
	raw     []byte
	failure string
	// seen holds, for each subject of the installed list, the latest moment
	// already handed on to be mirrored (invariant 37), so a revocation is
	// mirrored once and never once per read: a mirror repeated on every read
	// would move its moment forward and turn a revocation into a ban
	// (invariant 7). It is the installed list's subjects only.
	seen map[string]int64
}

// New returns the list for one peer issuer and its file, holding nothing yet:
// every miss refuses until a list verifies.
func New(iss, path string) *List {
	return &List{Iss: iss, Path: path, revs: delegation.NewRevocations(MaxAge, delegation.FailClosed), seen: map[string]int64{}}
}

// Read says what one read of the file did.
type Read struct {
	Iss, Path string
	// Changed is true when a list was installed; AsOf is its signed moment.
	Changed bool
	AsOf    int64
	// Entries is how many entries the installed list carries.
	Entries int
	// Err is why the file could not be used. Set on the first read a failure
	// is seen and not again while the same failure lasts; the held list stays.
	Err error
	// Recovered is true on the first good read after a failure.
	Recovered bool
	// New are the subject entries of the installed list never handed on
	// before: each is mirrored onto the agent bound to it here, once.
	New []delegation.Revocation
}

// Noteworthy is true when a read did something the log must say.
func (r Read) Noteworthy() bool { return r.Changed || r.Err != nil || r.Recovered || len(r.New) > 0 }

// ReadSignedFile reads the file again, verifies it against keys (the peer's key
// set as this site holds it now) and installs it. Whatever is wrong with the
// file, the held list stays: unreadable, oversized, not a list the peer
// signed, naming another issuer, from too far ahead, or older than the one
// held. It is read whole as the carrier wrote it, with nothing trimmed, because
// the verifier refuses any byte outside the compact form.
func (l *List) ReadSignedFile(keys delegation.Set, now time.Time) Read {
	r := Read{Iss: l.Iss, Path: l.Path}
	raw, err := readCapped(l.Path)
	var snap delegation.Snapshot
	if err == nil {
		snap, err = delegation.VerifyRevocationList(string(raw), keys, l.Iss, now)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err == nil && !bytes.Equal(raw, l.raw) {
		// Installed at its SIGNED moment, so its age is the peer's and not the
		// carrier's: a list delivered late is as old as it is.
		err = l.revs.Install(snap, time.Unix(snap.AsOf, 0))
	}
	if err != nil {
		if msg := err.Error(); msg != l.failure {
			l.failure = msg
			r.Err = fmt.Errorf("%s: %w", l.Path, err)
		}
		return r
	}
	r.Recovered = l.failure != ""
	l.failure = ""
	if bytes.Equal(raw, l.raw) {
		return r
	}
	l.raw = raw
	r.Changed, r.AsOf, r.Entries = true, snap.AsOf, len(snap.Revocations)
	// Each subject once, at the latest moment the list gives it, and handed on
	// only when that moment is later than the one handed on before. What is
	// remembered is the installed list's own subjects and nothing else, so the
	// memory is bounded by one list, whatever the peer sends over time.
	latest := map[string]delegation.Revocation{}
	for _, e := range snap.Revocations {
		if e.Subject == "" || e.Expires <= now.Unix() {
			continue
		}
		// A token's entry that names its subject too, with no moment, is the
		// token's revocation and not the subject's: handed on, it would revoke
		// everything the agent bound here holds.
		if e.IssuedBefore <= 0 {
			continue
		}
		if held, ok := latest[e.Subject]; ok && held.IssuedBefore >= e.IssuedBefore {
			continue
		}
		latest[e.Subject] = e
	}
	subjects := make([]string, 0, len(latest))
	for sub := range latest {
		subjects = append(subjects, sub)
	}
	sort.Strings(subjects)
	next := make(map[string]int64, len(latest))
	for _, sub := range subjects {
		e := latest[sub]
		next[sub] = e.IssuedBefore
		if held, ok := l.seen[sub]; ok && held >= e.IssuedBefore {
			continue
		}
		r.New = append(r.New, e)
	}
	l.seen = next
	return r
}

// ErrNotARegularFile refuses a path that is not a regular file before it is
// opened, so a FIFO cannot block the reader.
var ErrNotARegularFile = errors.New("not a regular file")

// ErrTooLarge refuses a file over MaxFileBytes.
var ErrTooLarge = errors.New("larger than a signed revocation list may be")

// readCapped reads the file whole, up to the cap. It is opened without
// blocking and judged by its descriptor, never by a stat of the path before the
// open: the directory is the carrier's, which this service trusts with
// nothing, a FIFO swapped in between would block the open for good, and one
// goroutine reads every peer's file, so it would stop them all.
func readCapped(path string) ([]byte, error) {
	f, err := openForRead(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNotARegularFile
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxFileBytes {
		return nil, ErrTooLarge
	}
	return raw, nil
}

// Check asks the held list about a peer's assertion: its jti, the names given
// (the door gives the peer's own name for its agent, the name space the list
// is written in), and its `iat` on the
// peer's clock, which is the clock the peer's `issued_before` was written by.
// A hit answers Listed at any age; otherwise the answer of the first party,
// which is Absent on a fresh list and Stale or Never, both refusing, on a list
// nobody can vouch for.
func (l *List) Check(jti string, parties []string, iat int64, now time.Time) delegation.Answer {
	var first delegation.Answer
	for i, p := range parties {
		id := ""
		if i == 0 {
			id = jti
		}
		a := l.revs.Check(id, p, iat, now)
		if a.Basis == delegation.BasisListed {
			return a
		}
		if i == 0 {
			first = a
		}
	}
	if len(parties) == 0 {
		return l.revs.Check(jti, "", iat, now)
	}
	return first
}

// AsOf is the signed moment of the held list; false while none has verified.
func (l *List) AsOf() (int64, bool) { return l.revs.AsOf() }
