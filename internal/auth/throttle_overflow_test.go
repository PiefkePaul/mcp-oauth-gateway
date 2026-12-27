package auth

import (
	"fmt"
	"testing"
	"time"
)

// A flood of made-up keys must not wipe the counter of an account that is
// being guessed at (issue 66): after the flood the next wrong password still
// blocks the account.
func TestLimiterFloodKeepsCountersOfAttackedKeys(t *testing.T) {
	limiter := newAttemptLimiter()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	target := loginEmailKey("victim@example.com")
	for i := 0; i < loginEmailLimit-1; i++ {
		if limiter.record(target, loginEmailLimit, loginEmailWindow, loginEmailBlock) {
			t.Fatalf("blocked too early at %d", i)
		}
	}
	for i := 0; i < 3*attemptLimiterMaxEntries; i++ {
		now = now.Add(time.Millisecond)
		limiter.record(loginEmailKey(fmt.Sprintf("made-up-%d@example.com", i)), loginEmailLimit, loginEmailWindow, loginEmailBlock)
	}
	if len(limiter.entries) > attemptLimiterMaxEntries {
		t.Fatalf("the table must stay bounded, has %d entries", len(limiter.entries))
	}
	if !limiter.record(target, loginEmailLimit, loginEmailWindow, loginEmailBlock) {
		t.Fatalf("the flood wiped the counter of the attacked account")
	}
}

// A block that is running survives the flood as well.
func TestLimiterFloodKeepsRunningBlocks(t *testing.T) {
	limiter := newAttemptLimiter()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	blocked := loginPairKey("victim@example.com", "203.0.113.7")
	for i := 0; i < loginPairLimit; i++ {
		limiter.record(blocked, loginPairLimit, loginPairWindow, loginPairBlock)
	}
	if limiter.blockedFor(blocked) == 0 {
		t.Fatalf("setup: key must be blocked")
	}
	for i := 0; i < 3*attemptLimiterMaxEntries; i++ {
		limiter.record(loginIPKey(fmt.Sprintf("2001:db8:%x:%x::/64", i>>16, i&0xffff)), loginIPLimit, loginIPWindow, loginIPBlock)
	}
	if limiter.blockedFor(blocked) == 0 {
		t.Fatalf("the flood lifted a running block")
	}
}

// Among keys that are not blocked, the ones with the fewest events go first,
// and a full table still takes new keys.
func TestLimiterEvictsWeakestEntriesFirst(t *testing.T) {
	limiter := newAttemptLimiter()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	for i := 0; i < attemptLimiterMaxEntries; i++ {
		key := fmt.Sprintf("k-%d", i)
		limiter.record(key, 100, time.Hour, time.Hour)
		if i%2 == 0 {
			limiter.record(key, 100, time.Hour, time.Hour)
		}
	}
	limiter.record("newcomer", 100, time.Hour, time.Hour)
	if limiter.entries["newcomer"] == nil {
		t.Fatalf("a full table must still take a new key")
	}
	if want := attemptLimiterMaxEntries - attemptLimiterMaxEntries/10 + 1; len(limiter.entries) != want {
		t.Fatalf("expected %d entries after making room, got %d", want, len(limiter.entries))
	}
	for i := 0; i < attemptLimiterMaxEntries; i += 2 {
		if limiter.entries[fmt.Sprintf("k-%d", i)] == nil {
			t.Fatalf("an entry with two events was dropped before entries with one")
		}
	}
}

// Even a table full of running blocks takes a new key: the blocks that end
// soonest give way.
func TestLimiterFullOfBlocksStillTakesNewKeys(t *testing.T) {
	limiter := newAttemptLimiter()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	for i := 0; i < attemptLimiterMaxEntries; i++ {
		limiter.record(fmt.Sprintf("b-%d", i), 1, time.Hour, time.Duration(i+1)*time.Second)
	}
	limiter.record("newcomer", 5, time.Hour, time.Hour)
	if limiter.entries["newcomer"] == nil || len(limiter.entries) > attemptLimiterMaxEntries {
		t.Fatalf("entries=%d", len(limiter.entries))
	}
	if limiter.entries["b-0"] != nil || limiter.entries[fmt.Sprintf("b-%d", attemptLimiterMaxEntries-1)] == nil {
		t.Fatalf("the blocks that end soonest must go first")
	}
}

// Counting on for a key that is already in a full table drops nothing.
func TestLimiterFullTableKeepsEverythingForKnownKeys(t *testing.T) {
	limiter := newAttemptLimiter()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	for i := 0; i < attemptLimiterMaxEntries; i++ {
		limiter.record(fmt.Sprintf("k-%d", i), 100, time.Hour, time.Hour)
	}
	limiter.record("k-7", 100, time.Hour, time.Hour)
	if len(limiter.entries) != attemptLimiterMaxEntries {
		t.Fatalf("a known key must not push others out: %d entries", len(limiter.entries))
	}
}

// Keys with a short window share the table with login counters that run 15
// minutes. A flood of short-lived keys must not clear login counters that
// are older than the short window (review 2339).
func TestLimiterShortWindowFloodKeepsLongWindowCounters(t *testing.T) {
	limiter := newAttemptLimiter()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	account := loginEmailKey("victim@example.com")
	pair := loginPairKey("victim@example.com", "203.0.113.7")
	for i := 0; i < loginEmailLimit-1; i++ {
		limiter.record(account, loginEmailLimit, loginEmailWindow, loginEmailBlock)
	}
	for i := 0; i < loginPairLimit-1; i++ {
		limiter.record(pair, loginPairLimit, loginPairWindow, loginPairBlock)
	}
	now = now.Add(registrationIPWindow + time.Second)
	for i := 0; i < 3*attemptLimiterMaxEntries; i++ {
		limiter.record(fmt.Sprintf("dcr-ip:198.51.%d.%d", i>>8, i&0xff), registrationIPLimit, registrationIPWindow, registrationIPWindow)
	}
	if !limiter.record(pair, loginPairLimit, loginPairWindow, loginPairBlock) {
		t.Fatalf("a flood of short-lived keys cleared the pair counter")
	}
	if !limiter.record(account, loginEmailLimit, loginEmailWindow, loginEmailBlock) {
		t.Fatalf("a flood of short-lived keys cleared the account counter")
	}
}

// Expired entries go by their own window: a short-lived key is cleared after
// its minute even when a login key asks for room.
func TestLimiterExpiresEachEntryByItsOwnWindow(t *testing.T) {
	limiter := newAttemptLimiter()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	for i := 0; i < attemptLimiterMaxEntries; i++ {
		limiter.record(fmt.Sprintf("dcr-ip:%d", i), registrationIPLimit, registrationIPWindow, registrationIPWindow)
	}
	now = now.Add(registrationIPWindow + time.Second)
	limiter.record(loginIPKey("203.0.113.7"), loginIPLimit, loginIPWindow, loginIPBlock)
	if len(limiter.entries) != 1 {
		t.Fatalf("expired short-lived keys must all go, %d entries left", len(limiter.entries))
	}
}

// How close a key is to its own limit decides, not the bare count: 4 of 5
// stays, 20 of 50 goes first.
func TestLimiterRanksByShareOfTheOwnLimit(t *testing.T) {
	limiter := newAttemptLimiter()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	pair := loginPairKey("victim@example.com", "203.0.113.7")
	for i := 0; i < loginPairLimit-1; i++ {
		limiter.record(pair, loginPairLimit, loginPairWindow, loginPairBlock)
	}
	for i := 0; i < attemptLimiterMaxEntries-1; i++ {
		key := loginIPKey(fmt.Sprintf("198.51.%d.%d", i>>8, i&0xff))
		for n := 0; n < 20; n++ {
			limiter.record(key, loginIPLimit, loginIPWindow, loginIPBlock)
		}
	}
	if len(limiter.entries) != attemptLimiterMaxEntries {
		t.Fatalf("setup: the table must be full, has %d entries", len(limiter.entries))
	}
	limiter.record("newcomer", 5, time.Hour, time.Hour)
	if limiter.entries[pair] == nil {
		t.Fatalf("4 of 5 was dropped before 20 of 50")
	}
}

// When expired entries already make room, nothing that still counts is
// dropped: one expired entry must not cost 1999 running blocks.
func TestLimiterKeepsLiveEntriesWhenExpiredOnesMakeRoom(t *testing.T) {
	limiter := newAttemptLimiter()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }

	limiter.record("short-lived", 5, time.Minute, time.Minute)
	now = now.Add(2 * time.Minute)
	for i := 0; i < attemptLimiterMaxEntries-1; i++ {
		limiter.record(fmt.Sprintf("b-%d", i), 1, time.Hour, time.Hour)
	}
	limiter.record("newcomer", 5, time.Hour, time.Hour)
	if len(limiter.entries) != attemptLimiterMaxEntries {
		t.Fatalf("only the expired entry may go, %d entries left", len(limiter.entries))
	}
	if limiter.entries["short-lived"] != nil || limiter.entries["newcomer"] == nil {
		t.Fatalf("the expired entry must make room for the new key")
	}
}
