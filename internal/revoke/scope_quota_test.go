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

func TestAScopedKeysStandingBansAreNotCappedByItsShare(t *testing.T) {
	// A ban never lapses, so a share of standing bans would be a lifetime
	// ceiling: a feed that bans leavers would be refused for good after its
	// thousandth, and the leaver's tokens with it. Only the ban's live half
	// counts in the share, and the bans together only meet the reserve.
	now := time.Unix(1_800_000_000, 0)
	l := NewWithClock(func() time.Time { return now })
	for round := 0; round < 3; round++ {
		for i := 0; i < MaxEntriesPerScope; i++ {
			e := scopedEntry(scopeA, round*MaxEntriesPerScope+i, now)
			e.Ban = true
			if err := l.AddScoped(e, scopeA); err != nil {
				t.Fatalf("round %d ban %d: %v", round, i, err)
			}
		}
		e := scopedEntry(scopeA, 99_999, now)
		e.Ban = true
		if err := l.AddScoped(e, scopeA); !errors.Is(err, ErrScopeFull) {
			t.Fatalf("round %d: a ban past the live share within the hour: %v, want ErrScopeFull", round, err)
		}
		now = now.Add(2 * time.Hour)
	}
	if _, banned := l.Banned([]string{scopeA + "p0"}); !banned {
		t.Fatal("the first ban does not stand")
	}
}

func TestScopedBansTogetherLeaveRoomForTheUnscoped(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewWithClock(func() time.Time { return now })
	n := 0
	for _, prefix := range []string{"user://a.example/", "user://b.example/"} {
		for k := 0; k < MaxBansPerScope; k++ {
			if k > 0 && k%MaxEntriesPerScope == 0 {
				now = now.Add(2 * time.Hour)
			}
			e := scopedEntry(prefix, k, now)
			e.Ban = true
			if err := l.AddScoped(e, prefix); err != nil {
				t.Fatalf("scoped ban %d (%s %d) below the reserve: %v", n, prefix, k, err)
			}
			n++
		}
		now = now.Add(2 * time.Hour)
	}
	if n != MaxEntries-ReservedForUnscoped {
		t.Fatalf("the two prefixes hold %d bans, want the whole scoped capacity", n)
	}
	e := scopedEntry("user://c.example/", 0, now)
	e.Ban = true
	if err := l.AddScoped(e, "user://c.example/"); !errors.Is(err, ErrListFull) {
		t.Fatalf("a scoped ban into the reserve: %v, want ErrListFull", err)
	}
	if err := l.Add(Entry{Subject: "agent://td/stop", IssuedBefore: now.Unix(), Expires: now.Add(time.Hour).Unix(), Actor: "op", Reason: "stop", Ban: true}); err != nil {
		t.Fatalf("an unscoped ban inside the reserve: %v", err)
	}
}

// One prefix may hold at most MaxBansPerScope standing bans, half of what the
// scoped keys may hold together, so a leaked scoped key cannot take every ban
// the other scoped keys could make.
func TestOnePrefixCannotTakeEveryScopedBan(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewWithClock(func() time.Time { return now })
	for k := 0; k < MaxBansPerScope; k++ {
		if k > 0 && k%MaxEntriesPerScope == 0 {
			now = now.Add(2 * time.Hour)
		}
		e := scopedEntry(scopeA, k, now)
		e.Ban = true
		if err := l.AddScoped(e, scopeA); err != nil {
			t.Fatalf("ban %d inside the prefix's bans: %v", k, err)
		}
	}
	now = now.Add(2 * time.Hour)
	e := scopedEntry(scopeA, MaxBansPerScope, now)
	e.Ban = true
	if err := l.AddScoped(e, scopeA); !errors.Is(err, ErrScopeBansFull) {
		t.Fatalf("a ban past the prefix's bans: %v, want ErrScopeBansFull", err)
	}
	if err := l.AddScoped(scopedEntry(scopeA, MaxBansPerScope+1, now), scopeA); err != nil {
		t.Fatalf("a plain revocation from the same prefix: %v", err)
	}
	other := scopedEntry("user://b.example/", 0, now)
	other.Ban = true
	if err := l.AddScoped(other, "user://b.example/"); err != nil {
		t.Fatalf("another prefix's ban: %v", err)
	}
}

func TestAScopedAddWithNoPrefixIsRefused(t *testing.T) {
	l := New()
	now := time.Now()
	if err := l.AddScoped(scopedEntry("user://x/", 0, now), ""); !errors.Is(err, ErrNoScope) {
		t.Fatalf("a scoped add with an empty prefix: %v, want ErrNoScope", err)
	}
}
