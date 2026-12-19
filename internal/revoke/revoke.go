// Package revoke holds the revocation list enforcement points consult, which
// none of them consulted until 2026-08-26 and tokenfuse's gateway has consulted
// since.
//
// # What that sentence used to say, and why the correction is part of the record
//
// It said "the revocation list every enforcement point consults", present
// tense, from the day this package was written. Nothing polled `/v1/revocations`
// in either language: tokenfuse's two doors passed a closure answering false and
// no Go consumer set `delegation.Options.Revoked`.
//
// That correction went stale eighty-seven minutes after it was committed, which
// is the more useful half of the record. tokenfuse's
// `crates/gateway/src/revocations.rs` landed the same evening: one background
// poller per process, a snapshot installed under a lock, and a synchronous read
// at both doors through `chainproof::resolve`, where a revoked delegation
// answers 401. So the list is consulted, by one caller, whenever
// `TOKENFUSE_DELEGATION_REVOCATIONS` names a URL. The Go side is the half still
// waiting: `delegation.Revocations` in agent-stack-go is a cache no service
// constructs.
//
// The reason both sentences are kept rather than replaced: a status line about
// what nobody has built yet is true for as long as it takes somebody to build
// it, and nothing makes it announce that it has expired. Anyone reading this
// package should date what it claims, here and in the README's Limits
// section, against the code it names.
//
// # Why this is the point of the whole service
//
// TokenFuse's kill switch stops MONEY: a 402 mid-run, before the provider
// bills. Revoking a delegation stops AUTHORITY: the right to act on somebody's
// behalf ends at every enforcement point at once, whatever the token says. That
// is the same switch on a different axis, and it is the one an incident actually
// needs.
//
// # Two shapes, because an incident has two shapes
//
// **By token id.** One token leaked. Precise, and the common case.
//
// **By subject, as of a moment.** An agent is compromised and nobody knows how
// many tokens it holds. Every token issued for that subject at or before that
// moment stops working, and one issued afterwards does not: an operator who
// revokes and then re-issues deliberately must not have to wait out a TTL, and
// a revocation that also killed future tokens would be a ban wearing a
// revocation's name.
//
// # Entries expire, and that is not a convenience
//
// A list that only grew would be handed to every enforcement point on every
// poll, for ever. Tokens are short-lived, so an entry is only load-bearing until
// the last token it could match has expired; after that it is weight. Each entry
// carries its own expiry and [List.Active] drops the rest.
package revoke

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// Entry is one revocation, in the form an enforcement point checks.
type Entry struct {
	// JTI revokes exactly one token. Empty when this is a subject entry.
	JTI string `json:"jti,omitempty"`
	// Subject revokes every token issued for it at or before IssuedBefore.
	Subject string `json:"subject,omitempty"`
	// IssuedBefore is a Unix second. Only meaningful with Subject.
	IssuedBefore int64 `json:"issued_before,omitempty"`
	// Expires is when this entry stops being load-bearing: the last moment a
	// token it could match might still be valid.
	Expires int64 `json:"expires"`
	// Actor and Reason are the audit half. A revocation with neither is an
	// outage somebody has to reconstruct from timing.
	Actor  string `json:"actor"`
	Reason string `json:"reason"`
	// Ban makes this subject entry ALSO a standing refusal to issue anything
	// naming the subject, until a Lift line removes it (CLAUDE.md invariant
	// 25). The revocation half (IssuedBefore, Expires) behaves exactly like an
	// ordinary subject entry and expires with it; the ban does not expire.
	// Invariant 7 is unchanged for every entry without this flag.
	Ban bool `json:"ban,omitempty"`
	// Lift is a store line, never a list entry: the ban on Subject ends here.
	// It names a subject, an actor and a reason, and nothing else.
	Lift bool `json:"lift,omitempty"`
}

// PublicEntry is one revocation as the PUBLIC list serves it: exactly what a
// verifier needs to refuse a token, and nothing about who revoked it or why.
//
// `@decided 2026-10-04`: `GET /v1/revocations` stays unauthenticated, because
// the enforcement points that poll it (tokenfuse's gateway, and any Go
// consumer of agent-stack-go's `delegation.ParseSnapshot`) carry no key for
// it, but its answer no longer carries `Actor` and `Reason`. Those are the
// operator's record: the event stream and the store keep them, and so does
// the in-memory [Entry].
//
// A dedicated type rather than `json:"-"` on [Entry], because [Entry] is also
// the store's line format and an omitted tag there would silently stop
// recording who revoked what, which invariant 6 exists to prevent. The JSON
// names and omission rules are the ones [Entry] has always had, because both
// consumers read those names and a rename is a consumer that silently stops
// matching.
type PublicEntry struct {
	JTI          string `json:"jti,omitempty"`
	Subject      string `json:"subject,omitempty"`
	IssuedBefore int64  `json:"issued_before,omitempty"`
	Expires      int64  `json:"expires"`
}

// Public is the public rendering of a set of entries.
//
// Never nil, even for no entries: it marshals as `[]`, and both consumers
// refuse a body whose `revocations` is missing or `null`, because reading that
// as "nothing revoked" is how a wrong upstream empties a gateway's list.
func Public(entries []Entry) []PublicEntry {
	out := make([]PublicEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, PublicEntry{
			JTI:          e.JTI,
			Subject:      e.Subject,
			IssuedBefore: e.IssuedBefore,
			Expires:      e.Expires,
		})
	}
	return out
}

// List is the in-memory revocation list.
//
// In memory, and said plainly rather than implied: a restart forgets, and every
// revoked token whose `exp` has not passed becomes live again. That is the one
// property here that needs a store before this service is trusted with a real
// incident, and it is in the README under Limits rather than left for
// somebody to find during one.
type List struct {
	mu      sync.Mutex
	entries []Entry
	// bans holds every standing ban, by subject, for as long as it stands:
	// past the expiry of its own revocation half, and pruned by nothing but
	// Lift.
	bans map[string]Entry
	// clock is what Add prunes against; nil is the wall clock.
	clock func() time.Time
}

func New() *List { return &List{} }

// NewWithClock is New pruning against now instead of the wall clock, so a
// test can fill the list and let its entries lapse without sleeping.
func NewWithClock(now func() time.Time) *List { return &List{clock: now} }

// MaxEntries caps how many revocations this list holds at once.
//
// Every entry lives up to config.MaxTTL (one hour) whether or not the token it
// names was ever real, so a caller that could revoke in a loop had an
// unbounded way to grow this process's memory. A list that only grew would
// hand every enforcement point that growth on every poll, for ever.
const MaxEntries = 10_000

// ErrListFull is returned by Add when the list is at MaxEntries after pruning
// expired entries. A caller that hits this is asked to slow down rather than
// handed silent growth.
var ErrListFull = errors.New("revocation list is at its ceiling")

// MaxEntriesPerScope caps the live entries whose subject begins with one
// scoped revoke key's prefix (invariant 30). ReservedForUnscoped is how many
// of MaxEntries, and of the standing bans, the scoped keys together never
// take, for the keys that can revoke anybody and for this service's own
// revocations (an agent's removal, a peer's mirror).
//
// Without them a narrow key, the kind handed to an automated deprovisioning
// feed so that its leak costs little, could fill the one list every
// enforcement point polls, and from then on nobody could revoke anything, an
// agent included, until an hour of entries lapsed.
//
// The share is the PREFIX's, counted from the list itself, so it needs no
// state of its own and holds across a restart: every live entry under the
// prefix counts, whoever wrote it (a bare key, a removal, a narrower scoped
// key whose prefix lies under this one). Standing bans are not in the hourly
// share, because a ban never lapses; a ban's revocation half is a live entry
// and counts like any other, and the standing bans under one prefix meet
// MaxBansPerScope and the reserve.
//
// MaxBansPerScope caps the standing bans under one prefix at half of what the
// scoped keys may hold together, so one leaked scoped key cannot take every
// ban the others could make. It is a lifetime ceiling, since bans never
// lapse: past it a lift, or a bare key, is the way on, and the refusal says so
// apart from the hourly share (ErrScopeBansFull).
const (
	MaxEntriesPerScope  = 1_000
	ReservedForUnscoped = 1_000
	MaxBansPerScope     = (MaxEntries - ReservedForUnscoped) / 2
)

// ErrScopeFull is returned by AddScoped when the key's prefix already holds
// MaxEntriesPerScope live entries, or standing bans for a new ban.
var ErrScopeFull = errors.New("the revoke key's scope holds as many live entries as it may")

// ErrScopeBansFull is returned by AddScoped for a new ban when the prefix
// already holds MaxBansPerScope standing bans.
var ErrScopeBansFull = errors.New("the revoke key's scope holds as many standing bans as it may")

// ErrNoScope is returned by AddScoped for an empty prefix.
var ErrNoScope = errors.New("a scoped revocation names no prefix")

// AddScoped is Add for a revocation a scoped key asked for: the same pruning
// and the same repeat rule, and then the quota. prefix is the key's own; an
// empty one is refused, because a scoped key without a prefix is a
// configuration this service refuses at the start and must not meet here.
func (l *List) AddScoped(e Entry, prefix string) error {
	if prefix == "" {
		return ErrNoScope
	}
	return l.add(e, prefix)
}

// Add records a revocation, pruning expired entries first so pressure that has
// already lapsed cannot itself keep a fresh revocation out.
//
// It prunes against the list's own clock (the wall clock, or the one given to
// NewWithClock) while Active and Revoked take the caller's: in production both
// are the wall clock, and a test that injects a clock gives the list the same
// one.
//
// A ban entry (e.Ban) also records the standing ban on its subject; one whose
// revocation half has already expired (a ban restored from the store long
// after it was made) records the ban and adds no list entry.
func (l *List) Add(e Entry) error { return l.add(e, "") }

// add is Add, with the quota of a scoped key when prefix is not empty.
func (l *List) add(e Entry, prefix string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().Unix()
	if l.clock != nil {
		now = l.clock().Unix()
	}
	kept := l.entries[:0]
	for _, x := range l.entries {
		if x.Expires > now {
			kept = append(kept, x)
		}
	}
	l.entries = kept
	if e.Ban {
		if _, standing := l.bans[e.Subject]; !standing {
			if len(l.bans) >= MaxEntries || prefix != "" && len(l.bans) >= MaxEntries-ReservedForUnscoped {
				return ErrListFull
			}
			if prefix != "" && l.bansUnder(prefix) >= MaxBansPerScope {
				return ErrScopeBansFull
			}
		}
		if e.Expires <= now {
			l.recordBan(e)
			return nil
		}
	}
	// The same revocation again, by the same actor for the same reason (a
	// caller repeating one it was not told succeeded, a feed retrying): one
	// entry covers both, so repeating it neither grows the list nor fills it.
	// The entry kept covers every token either names until either's expiry.
	for i, x := range l.entries {
		if !sameRevocation(x, e) {
			continue
		}
		if covers(x, e) {
			return nil
		}
		if covers(e, x) {
			l.entries[i] = e
			if e.Ban {
				l.recordBan(e)
			}
			return nil
		}
	}
	if len(l.entries) >= MaxEntries || prefix != "" && len(l.entries) >= MaxEntries-ReservedForUnscoped {
		return ErrListFull
	}
	if prefix != "" && l.entriesUnder(prefix) >= MaxEntriesPerScope {
		return ErrScopeFull
	}
	l.entries = append(l.entries, e)
	if e.Ban {
		l.recordBan(e)
	}
	return nil
}

// entriesUnder counts the live entries whose subject begins with prefix.
func (l *List) entriesUnder(prefix string) int {
	n := 0
	for _, x := range l.entries {
		if strings.HasPrefix(x.Subject, prefix) {
			n++
		}
	}
	return n
}

// bansUnder counts the standing bans whose subject begins with prefix.
func (l *List) bansUnder(prefix string) int {
	n := 0
	for subject := range l.bans {
		if strings.HasPrefix(subject, prefix) {
			n++
		}
	}
	return n
}

// sameRevocation answers whether a and b revoke the same thing for the same
// recorded cause.
func sameRevocation(a, b Entry) bool {
	return a.JTI == b.JTI && a.Subject == b.Subject && a.Actor == b.Actor && a.Reason == b.Reason
}

// covers answers whether a revokes everything b does, for at least as long:
// every token b's moment covers a's does too, until b's expiry or later, and a
// is a ban wherever b is.
func covers(a, b Entry) bool {
	return a.IssuedBefore >= b.IssuedBefore && a.Expires >= b.Expires && (a.Ban || !b.Ban)
}

func (l *List) recordBan(e Entry) {
	if l.bans == nil {
		l.bans = map[string]Entry{}
	}
	l.bans[e.Subject] = e
}

// Active returns the entries still worth checking, oldest expiry first.
func (l *List) Active(now time.Time) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.entries[:0]
	for _, e := range l.entries {
		if e.Expires > now.Unix() {
			kept = append(kept, e)
		}
	}
	l.entries = kept
	out := make([]Entry, len(l.entries))
	copy(out, l.entries)
	sort.Slice(out, func(i, j int) bool { return out[i].Expires < out[j].Expires })
	return out
}

// Revoked reports whether a token is revoked, and by which entry.
//
// `issuedAt` is the token's own `iat`. A subject entry matches a token issued AT
// or BEFORE its moment; strictly before would leave a token minted in the same
// second as the revocation alive, which is exactly the second an incident
// happens in.
func (l *List) Revoked(jti, subject string, issuedAt int64, now time.Time) (Entry, bool) {
	return l.RevokedAny(jti, []string{subject}, issuedAt, now)
}

// RevokedAny is Revoked over every party in a token's chain at once: the
// subject at the root and every actor in `act`, in the order the caller gives
// them, first hit wins.
//
// A subject entry names a PARTY, and the party an operator revokes when an
// agent is compromised sits in `act`, with a human at the root. Asking about
// `sub` alone matched nothing for such an entry and revoked nobody, which is
// what every enforcement point did until 2026-09-17; one `Active` call serves
// the whole chain so a 32-entry chain costs one prune, not 32.
func (l *List) RevokedAny(jti string, parties []string, issuedAt int64, now time.Time) (Entry, bool) {
	active := l.Active(now)
	for _, e := range active {
		if e.JTI != "" && e.JTI == jti {
			return e, true
		}
	}
	for _, party := range parties {
		for _, e := range active {
			if e.Subject != "" && e.Subject == party && issuedAt <= e.IssuedBefore {
				return e, true
			}
		}
	}
	return Entry{}, false
}

// Banned reports whether any of these parties stands banned, and by which
// ban, first hit in the order given. Every issuance path asks it about every
// party it is about to put in a token (invariant 25, gate
// scripts/every-issuance-checks-the-ban.sh).
func (l *List) Banned(parties []string) (Entry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, p := range parties {
		if e, ok := l.bans[p]; ok && p != "" {
			return e, true
		}
	}
	return Entry{}, false
}

// Lift ends the ban on subject and answers whether there was one. It never
// un-revokes: the subject's revocation half stays in force until its own
// expiry, as an ordinary subject entry, so the tokens the subject held when it
// was banned stay dead.
func (l *List) Lift(subject string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.bans[subject]; !ok {
		return false
	}
	delete(l.bans, subject)
	for i := range l.entries {
		if l.entries[i].Subject == subject {
			l.entries[i].Ban = false
		}
	}
	return true
}

// Bans returns every standing ban, sorted by subject.
func (l *List) Bans() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, 0, len(l.bans))
	for _, e := range l.bans {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}

// Snapshot is what the store must hold for a reopen at now to restore this
// list, the set OpenStore writes when it compacts at start: every active
// entry, carrying the ban flag only where it is the subject's standing ban (a
// replaced ban is an ordinary subject revocation, and so is a lifted one), and
// every standing ban not written as one of those. One ban line per subject,
// so the order a reopen reads them in cannot pick the wrong one.
//
// Which bans stand is decided by l.bans, never by the clock: a reader that
// asked Active a second later than now (a door polling, an exchange) may
// already have pruned a ban's entry whose expiry now has not reached, and a
// clock that stepped back does the same. A ban decided by time would then be
// in neither half, and the compaction would erase from disk a ban this process
// still enforces.
func (l *List) Snapshot(now time.Time) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, 0, len(l.entries)+len(l.bans))
	written := map[string]bool{}
	for _, e := range l.entries {
		if e.Expires <= now.Unix() {
			continue
		}
		if e.Ban {
			if b, ok := l.bans[e.Subject]; !ok || b != e || written[e.Subject] {
				e.Ban = false
			} else {
				written[e.Subject] = true
			}
		}
		out = append(out, e)
	}
	var standing []Entry
	for subject, b := range l.bans {
		if !written[subject] {
			standing = append(standing, b)
		}
	}
	sort.Slice(standing, func(i, j int) bool { return standing[i].Subject < standing[j].Subject })
	return append(out, standing...)
}
