package xaa

import (
	"errors"
	"strings"
	"sync"
	"time"
)

// MaxReplayEntries bounds the whole jti replay cache: an assertion an
// attacker can mint in a loop must not be an unbounded way to grow this
// process's memory, the reason internal/revoke.MaxEntries (10,000, a separate
// list) bounds the revocation list. 50,000 is five issuers at their own share.
// With a jti held to 256 bytes (MaxJTILength here, 256 for a peer) a full
// cache is about 15 MB for the keys alone.
const MaxReplayEntries = 50_000

// MaxReplayEntriesPerIssuer bounds what ONE issuer may hold, so a noisy issuer
// refuses only itself. 10,000 was the whole cache before the share existed, so
// one issuer keeps all the room it had: for a peer's five-minute tokens that is
// about thirty a second sustained, for an assertion's one-hour lifetime about
// 2.8 a second. Past that the issuer is refused until its entries expire.
const MaxReplayEntriesPerIssuer = 10_000

// ErrReplayIssuerFull means this issuer alone is at its own bound.
var ErrReplayIssuerFull = errors.New("xaa: this issuer's share of the replay cache is at its ceiling")

// ErrReplayed means this exact (issuer, jti) pair was already redeemed inside
// its own assertion's lifetime.
var ErrReplayed = errors.New("xaa: this assertion has been presented before")

// ErrReplayCacheFull means the cache is at MaxReplayEntries after pruning
// every entry that can no longer match a live assertion.
var ErrReplayCacheFull = errors.New("xaa: the replay cache is at its ceiling")

// ReplayCache is the bounded, in-memory jti replay cache the plan calls for:
// keyed by issuer and jti, pruned at each entry's own exp. A restart forgets
// it, which is a named limitation (README Limits) rather than a defect:
// making it durable would put a store on the request path of every XAA
// redemption, the same trade the DPoP replay window in agent-stack-go
// already makes and documents.
//
// Two bounds, both failing closed. One issuer may hold at most perIssuer
// entries (ErrReplayIssuerFull), so a noisy issuer refuses only itself; the
// cache as a whole holds at most total (ErrReplayCacheFull), so the memory is
// bounded however many issuers there are.
type ReplayCache struct {
	mu   sync.Mutex
	seen map[string]int64 // "iss\x00jti" -> exp, Unix seconds
	held map[string]int   // issuer -> entries it holds; absent at zero
	// nextExp is the earliest exp in seen, so pruning scans only when
	// something has expired. Valid while len(seen) > 0.
	nextExp int64

	perIssuer, total int
}

// NewReplayCache returns an empty cache with the default bounds.
func NewReplayCache() *ReplayCache {
	return NewReplayCacheBounded(MaxReplayEntriesPerIssuer, MaxReplayEntries)
}

// NewReplayCacheBounded returns an empty cache holding at most perIssuer
// entries per issuer and total in all.
func NewReplayCacheBounded(perIssuer, total int) *ReplayCache {
	return &ReplayCache{seen: make(map[string]int64), held: make(map[string]int), perIssuer: perIssuer, total: total}
}

// Spend remembers a verified assertion's jti until its exp, or answers
// ErrReplayed if it was spent before. The grant calls it last, once the token
// is signed and before it is answered (CLAUDE.md invariant 18), so only an
// issued token spends one.
func (c *ReplayCache) Spend(a Assertion, now time.Time) error {
	return c.CheckAndRemember(a.Issuer, a.JTI, time.Unix(a.Expires, 0), now)
}

// CheckAndRemember reports whether (iss, jti) has been seen before pruning,
// and if not, remembers it until exp. now is the caller's clock, so this is
// testable without sleeping.
//
// Entries are pruned as soon as one has expired (the earliest exp is kept, so
// a call with nothing expired scans nothing): the cache is bounded and an
// assertion's own lifetime is capped at one hour, so the scan stays small, and
// a caller under real load is exactly the caller whose stale entries are also
// being produced fastest. A repeat is judged before the bounds, so a spent jti
// is a replay even from an issuer at its bound.
func (c *ReplayCache) CheckAndRemember(iss, jti string, exp, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	nowUnix := now.Unix()
	if len(c.seen) > 0 && c.nextExp <= nowUnix {
		c.prune(nowUnix)
	}
	key := iss + "\x00" + jti
	if _, ok := c.seen[key]; ok {
		return ErrReplayed
	}
	if c.held[iss] >= c.perIssuer {
		return ErrReplayIssuerFull
	}
	if len(c.seen) >= c.total {
		return ErrReplayCacheFull
	}
	e := exp.Unix()
	if len(c.seen) == 0 || e < c.nextExp {
		c.nextExp = e
	}
	c.seen[key] = e
	c.held[iss]++
	return nil
}

// prune drops every entry that can no longer match a live assertion and
// recomputes the earliest exp of those that remain.
func (c *ReplayCache) prune(nowUnix int64) {
	first := int64(0)
	for k, e := range c.seen {
		if e <= nowUnix {
			delete(c.seen, k)
			iss := k[:strings.IndexByte(k, 0)]
			if c.held[iss]--; c.held[iss] <= 0 {
				delete(c.held, iss)
			}
			continue
		}
		if first == 0 || e < first {
			first = e
		}
	}
	c.nextExp = first
}

// issuersHeld reports how many issuers the cache is tracking a count for.
func (c *ReplayCache) issuersHeld() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.held)
}
