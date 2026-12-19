package revoke

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// A scoped revoke key (invariant 30) may not fill the list every enforcement
// point polls: its subjects hold at most MaxEntriesPerScope live entries, and
// all scoped keys together leave ReservedForUnscoped slots to the keys that
// can revoke anybody, so an operator can still stop an agent while a feed
// with a narrow key is flooding.

const scopeA = "user://a.example/"

func scopedEntry(prefix string, i int, now time.Time) Entry {
	return Entry{
		Subject: fmt.Sprintf("%sp%d", prefix, i), IssuedBefore: now.Unix(),
		Expires: now.Add(time.Hour).Unix(), Actor: "feed", Reason: "left",
	}
}

func TestAScopedKeyHoldsAtMostItsShareOfTheList(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewWithClock(func() time.Time { return now })
	for i := 0; i < MaxEntriesPerScope; i++ {
		if err := l.AddScoped(scopedEntry(scopeA, i, now), scopeA); err != nil {
			t.Fatalf("entry %d inside the share: %v", i, err)
		}
	}
	err := l.AddScoped(scopedEntry(scopeA, MaxEntriesPerScope, now), scopeA)
	if !errors.Is(err, ErrScopeFull) {
		t.Fatalf("an entry past the scope's share: %v, want ErrScopeFull", err)
	}
	if err := l.Add(Entry{Subject: "agent://td/triage", IssuedBefore: now.Unix(), Expires: now.Add(time.Hour).Unix(), Actor: "op", Reason: "stop"}); err != nil {
		t.Fatalf("an unscoped revocation after the scope filled its share: %v", err)
	}
	if err := l.AddScoped(scopedEntry("user://b.example/", 0, now), "user://b.example/"); err != nil {
		t.Fatalf("another scope is not limited by the first one's share: %v", err)
	}
}

func TestARepeatedScopedRevocationAtTheShareIsNotRefused(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewWithClock(func() time.Time { return now })
	for i := 0; i < MaxEntriesPerScope; i++ {
		if err := l.AddScoped(scopedEntry(scopeA, i, now), scopeA); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.AddScoped(scopedEntry(scopeA, 7, now), scopeA); err != nil {
		t.Fatalf("a feed repeating a revocation it already made: %v", err)
	}
}

func TestScopedKeysTogetherLeaveRoomForTheUnscoped(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewWithClock(func() time.Time { return now })
	n := 0
	for s := 0; n < MaxEntries-ReservedForUnscoped; s++ {
		prefix := fmt.Sprintf("user://s%d.example/", s)
		for i := 0; i < MaxEntriesPerScope && n < MaxEntries-ReservedForUnscoped; i++ {
			if err := l.AddScoped(scopedEntry(prefix, i, now), prefix); err != nil {
				t.Fatalf("scoped entry %d below the reserve: %v", n, err)
			}
			n++
		}
	}
	if err := l.AddScoped(scopedEntry("user://fresh.example/", 0, now), "user://fresh.example/"); !errors.Is(err, ErrListFull) {
		t.Fatalf("a scoped entry into the reserve: %v, want ErrListFull", err)
	}
	for i := 0; i < ReservedForUnscoped; i++ {
		if err := l.Add(Entry{Subject: fmt.Sprintf("agent://td/a%d", i), IssuedBefore: now.Unix(), Expires: now.Add(time.Hour).Unix(), Actor: "op", Reason: "stop"}); err != nil {
			t.Fatalf("unscoped entry %d inside the reserve: %v", i, err)
		}
	}
	if err := l.Add(Entry{Subject: "agent://td/one-more", IssuedBefore: now.Unix(), Expires: now.Add(time.Hour).Unix(), Actor: "op", Reason: "stop"}); !errors.Is(err, ErrListFull) {
		t.Fatalf("past MaxEntries: %v, want ErrListFull", err)
	}
}

func TestAScopedBanCountsAgainstItsShare(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewWithClock(func() time.Time { return now })
	for i := 0; i < MaxEntriesPerScope; i++ {
		e := scopedEntry(scopeA, i, now)
		e.Ban = true
		if err := l.AddScoped(e, scopeA); err != nil {
			t.Fatalf("ban %d inside the share: %v", i, err)
		}
	}
	// Let every revocation half lapse: the bans stand and still count.
	now = now.Add(2 * time.Hour)
	e := scopedEntry(scopeA, MaxEntriesPerScope, now)
	e.Ban = true
	if err := l.AddScoped(e, scopeA); !errors.Is(err, ErrScopeFull) {
		t.Fatalf("a ban past the scope's share of standing bans: %v, want ErrScopeFull", err)
	}
	plain := scopedEntry(scopeA, MaxEntriesPerScope+1, now)
	if err := l.AddScoped(plain, scopeA); err != nil {
		t.Fatalf("a plain revocation once the lapsed entries are pruned: %v", err)
	}
}

func TestAScopedAddWithNoPrefixIsRefused(t *testing.T) {
	l := New()
	now := time.Now()
	if err := l.AddScoped(scopedEntry("user://x/", 0, now), ""); err == nil {
		t.Fatal("a scoped add with an empty prefix was accepted")
	}
}
