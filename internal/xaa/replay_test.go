package xaa

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestAFreshJTIIsRemembered(t *testing.T) {
	c := NewReplayCache()
	now := time.Now()
	if err := c.CheckAndRemember("https://idp.example", "j1", now.Add(time.Hour), now); err != nil {
		t.Fatalf("a jti seen for the first time was refused: %v", err)
	}
}

func TestAReplayedJTIIsRefused(t *testing.T) {
	c := NewReplayCache()
	now := time.Now()
	if err := c.CheckAndRemember("https://idp.example", "j1", now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckAndRemember("https://idp.example", "j1", now.Add(time.Hour), now); !errors.Is(err, ErrReplayed) {
		t.Fatalf("a repeated jti got %v, want ErrReplayed", err)
	}
}

// The same jti from a DIFFERENT issuer is a different assertion: the cache is
// keyed by (issuer, jti), never jti alone, because two IdPs are free to
// number their own tokens however they like.
func TestTheSameJTIFromADifferentIssuerIsNotAReplay(t *testing.T) {
	c := NewReplayCache()
	now := time.Now()
	if err := c.CheckAndRemember("https://idp-a.example", "same-jti", now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckAndRemember("https://idp-b.example", "same-jti", now.Add(time.Hour), now); err != nil {
		t.Fatalf("the same jti from a different issuer was refused as a replay: %v", err)
	}
}

// Pruned at exp, not at first sight: an entry that has expired can no longer
// match a live assertion, so forgetting it is safe and is what keeps the
// cache from growing without bound across an hour of legitimate traffic.
func TestAnExpiredEntryIsPrunedAndItsJTICanBeSeenAgain(t *testing.T) {
	c := NewReplayCache()
	now := time.Now()
	if err := c.CheckAndRemember("https://idp.example", "j1", now.Add(time.Second), now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Minute)
	if err := c.CheckAndRemember("https://idp.example", "j1", later.Add(time.Hour), later); err != nil {
		t.Fatalf("a jti whose earlier entry had already expired was refused: %v", err)
	}
}

// The global ceiling still fails closed for everybody: five issuers at their
// own bound fill the cache, and a sixth, who holds nothing, is refused.
func TestTheReplayCacheRefusesRatherThanGrowWithoutBound(t *testing.T) {
	c := NewReplayCache()
	now := time.Now()
	exp := now.Add(time.Hour)
	issuers := MaxReplayEntries / MaxReplayEntriesPerIssuer
	for n := 0; n < issuers; n++ {
		iss := "https://idp-" + jtiFor(n) + ".example"
		for i := 0; i < MaxReplayEntriesPerIssuer; i++ {
			if err := c.CheckAndRemember(iss, jtiFor(i), exp, now); err != nil {
				t.Fatalf("issuer %d entry %d: %v", n, i, err)
			}
		}
	}
	if err := c.CheckAndRemember("https://latecomer.example", "one-too-many", exp, now); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("the cache at its ceiling got %v, want ErrReplayCacheFull", err)
	}
}

func TestTheDefaultBoundsLeaveRoomForSeveralIssuers(t *testing.T) {
	if MaxReplayEntriesPerIssuer < 1 || MaxReplayEntries < 2*MaxReplayEntriesPerIssuer {
		t.Fatalf("per issuer %d, total %d: one issuer could fill the whole cache", MaxReplayEntriesPerIssuer, MaxReplayEntries)
	}
}

// One issuer at its own bound is refused alone: the cache is shared, the
// bound is not.
func TestOneIssuerAtItsBoundIsRefusedAndOthersAreNot(t *testing.T) {
	c := NewReplayCacheBounded(3, 100)
	now := time.Now()
	exp := now.Add(5 * time.Minute)
	for i := 0; i < 3; i++ {
		if err := c.CheckAndRemember("https://noisy.example", jtiFor(i), exp, now); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	err := c.CheckAndRemember("https://noisy.example", "one-too-many", exp, now)
	if !errors.Is(err, ErrReplayIssuerFull) || errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("the noisy issuer's fourth got %v, want ErrReplayIssuerFull and not the global one", err)
	}
	if err := c.CheckAndRemember("https://quiet.example", "j1", exp, now); err != nil {
		t.Fatalf("a quiet issuer was refused because another is full: %v", err)
	}
}

// A jti already spent is a replay even when its issuer is at the bound: the
// answer an operator reads must not blur the two.
func TestAReplayAtTheIssuersBoundIsStillAReplay(t *testing.T) {
	c := NewReplayCacheBounded(2, 100)
	now := time.Now()
	exp := now.Add(time.Minute)
	_ = c.CheckAndRemember("https://i.example", "a", exp, now)
	_ = c.CheckAndRemember("https://i.example", "b", exp, now)
	if err := c.CheckAndRemember("https://i.example", "a", exp, now); !errors.Is(err, ErrReplayed) {
		t.Fatalf("a spent jti at the bound got %v, want ErrReplayed", err)
	}
}

// Expiry gives an issuer its room back, and only for what expired: the count
// follows the entries, so a count that is never decremented (or never kept)
// is caught here.
func TestAnIssuersRoomComesBackAsItsEntriesExpire(t *testing.T) {
	c := NewReplayCacheBounded(3, 100)
	now := time.Now()
	soon, late := now.Add(time.Minute), now.Add(time.Hour)
	_ = c.CheckAndRemember("https://i.example", "a", soon, now)
	_ = c.CheckAndRemember("https://i.example", "b", soon, now)
	_ = c.CheckAndRemember("https://i.example", "c", late, now)
	if err := c.CheckAndRemember("https://i.example", "d", late, now); !errors.Is(err, ErrReplayIssuerFull) {
		t.Fatalf("control: at the bound got %v", err)
	}
	after := now.Add(2 * time.Minute) // a and b are gone, c stays
	for _, j := range []string{"d", "e"} {
		if err := c.CheckAndRemember("https://i.example", j, late, after); err != nil {
			t.Fatalf("room freed by expiry, %s refused: %v", j, err)
		}
	}
	if err := c.CheckAndRemember("https://i.example", "f", late, after); !errors.Is(err, ErrReplayIssuerFull) {
		t.Fatalf("c, d and e fill the bound again, f got %v", err)
	}
}

// The global ceiling is separate and shared: when it is reached everybody is
// refused, an issuer under its own bound included, with its own error.
func TestTheTotalCeilingRefusesAnIssuerUnderItsOwnBound(t *testing.T) {
	c := NewReplayCacheBounded(3, 5)
	now := time.Now()
	exp := now.Add(time.Minute)
	for i := 0; i < 3; i++ {
		_ = c.CheckAndRemember("https://a.example", jtiFor(i), exp, now)
	}
	for i := 0; i < 2; i++ {
		if err := c.CheckAndRemember("https://b.example", jtiFor(i), exp, now); err != nil {
			t.Fatal(err)
		}
	}
	err := c.CheckAndRemember("https://c.example", "j", exp, now)
	if !errors.Is(err, ErrReplayCacheFull) || errors.Is(err, ErrReplayIssuerFull) {
		t.Fatalf("a newcomer at the total ceiling got %v, want ErrReplayCacheFull", err)
	}
}

// An issuer whose entries all expired holds nothing: its share must not be
// remembered as a count of zero forever, which would grow with every issuer
// ever seen.
func TestAnIssuerWithNothingLeftIsForgotten(t *testing.T) {
	c := NewReplayCacheBounded(3, 100)
	now := time.Now()
	_ = c.CheckAndRemember("https://gone.example", "a", now.Add(time.Second), now)
	_ = c.CheckAndRemember("https://other.example", "a", now.Add(time.Hour), now.Add(time.Minute))
	if n := c.issuersHeld(); n != 1 {
		t.Fatalf("%d issuers tracked after one had expired out, want 1", n)
	}
}

// The second an entry expires in is the second it stops counting.
func TestAnEntryIsGoneAtTheSecondItExpires(t *testing.T) {
	c := NewReplayCacheBounded(1, 100)
	now := time.Now()
	if err := c.CheckAndRemember("https://i.example", "a", now.Add(10*time.Second), now); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckAndRemember("https://i.example", "b", now.Add(time.Hour), now.Add(9*time.Second)); !errors.Is(err, ErrReplayIssuerFull) {
		t.Fatalf("control: one second before its exp the entry still counts, got %v", err)
	}
	if err := c.CheckAndRemember("https://i.example", "b", now.Add(time.Hour), now.Add(10*time.Second)); err != nil {
		t.Fatalf("at its exp the entry still counted: %v", err)
	}
}

// An entry that expires sooner than the ones already held, remembered later,
// is still pruned on time.
func TestAnEarlierExpiryRememberedLaterIsStillPruned(t *testing.T) {
	c := NewReplayCacheBounded(2, 100)
	now := time.Now()
	_ = c.CheckAndRemember("https://i.example", "late", now.Add(time.Hour), now)
	_ = c.CheckAndRemember("https://i.example", "soon", now.Add(time.Minute), now)
	after := now.Add(2 * time.Minute)
	if err := c.CheckAndRemember("https://i.example", "next", now.Add(time.Hour), after); err != nil {
		t.Fatalf("the entry that expired a minute ago still held the issuer's room: %v", err)
	}
}

// A prune that leaves entries with different expiries keeps the EARLIEST of
// them as the next time to scan: kept as the latest, the one that expires
// first would hold its issuer's room for as long as the last.
func TestAPruneKeepsTheEarliestRemainingExpiry(t *testing.T) {
	c := NewReplayCacheBounded(3, 100)
	now := time.Now()
	_ = c.CheckAndRemember("https://i.example", "a", now.Add(time.Minute), now)
	_ = c.CheckAndRemember("https://i.example", "c", now.Add(60*time.Minute), now)
	_ = c.CheckAndRemember("https://i.example", "b", now.Add(10*time.Minute), now)
	// a expires and is pruned; b and c remain, and d fills the bound.
	if err := c.CheckAndRemember("https://i.example", "d", now.Add(60*time.Minute), now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckAndRemember("https://i.example", "e", now.Add(60*time.Minute), now.Add(11*time.Minute)); err != nil {
		t.Fatalf("b expired at ten minutes and still held the issuer's room at eleven: %v", err)
	}
}

// The cache is one lock over three fields; many callers at once must leave
// them agreeing. Meaningful under -race, which CI runs and the mutant script
// runs this package with.
func TestManyCallersAtOnceLeaveTheCountsTrue(t *testing.T) {
	c := NewReplayCacheBounded(1000, 100000)
	now := time.Now()
	exp := now.Add(time.Hour)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_ = c.CheckAndRemember("https://i"+jtiFor(i%4)+".example", jtiFor(g*1000+i), exp, now)
			}
		}()
	}
	wg.Wait()
	if n := c.issuersHeld(); n != 4 {
		t.Fatalf("%d issuers tracked, want 4", n)
	}
	if err := c.CheckAndRemember("https://ia.example", jtiFor(0), exp, now); !errors.Is(err, ErrReplayed) {
		t.Fatalf("a jti remembered under load was forgotten: %v", err)
	}
}

func jtiFor(i int) string {
	// A cheap, collision-free id generator for the ceiling test: no need for
	// randomness here, only distinctness.
	b := make([]byte, 0, 12)
	for i > 0 || len(b) == 0 {
		b = append(b, byte('a'+i%26))
		i /= 26
	}
	return string(b)
}
