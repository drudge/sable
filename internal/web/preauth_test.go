package web

import (
	"testing"
	"time"
)

func TestPreAuthTokensAreOneTimeAndExpire(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.August, 8, 12, 0, 0, 0, time.UTC)
	store := newPreAuthTokenStore()
	store.now = func() time.Time { return now }

	oneTimeToken, err := store.issue("192.0.2.1")
	if err != nil {
		t.Fatalf("issue() error = %v", err)
	}
	if !store.consume(oneTimeToken) {
		t.Fatal("first token consumption failed")
	}
	if store.consume(oneTimeToken) {
		t.Fatal("token was accepted more than once")
	}

	expiringToken, err := store.issue("192.0.2.1")
	if err != nil {
		t.Fatalf("issue() error = %v", err)
	}
	now = now.Add(preAuthTokenTTL)
	if store.consume(expiringToken) {
		t.Fatal("expired token was accepted")
	}
}

// One client asking for the sign-in page over and over only pushes out its own
// tokens, never another browser's.
func TestPreAuthTokensFromOneClientCannotEvictAnother(t *testing.T) {
	t.Parallel()

	store := newPreAuthTokenStore()
	victim, err := store.issue("192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	var first string
	for index := range maxPreAuthTokens + maxPreAuthTokensPerClient {
		token, err := store.issue("198.51.100.7")
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			first = token
		}
	}
	if size := len(store.entries); size > maxPreAuthTokensPerClient+1 {
		t.Fatalf("store holds %d tokens; want the flood capped at %d", size, maxPreAuthTokensPerClient)
	}
	if store.consume(first) {
		t.Fatal("the flooding client's oldest token survived")
	}
	if !store.consume(victim) {
		t.Fatal("another client's token was evicted")
	}
}
