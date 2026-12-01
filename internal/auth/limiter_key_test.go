package auth

import (
	"strings"
	"testing"
)

// Gemini's third review: the limiter keyed on the username as typed, so ten
// thousand tracked keys could each be as long as a request body.
func TestLoginLimiterKeysHaveABoundedSize(t *testing.T) {
	short := loginLimiterKey("admin", "192.0.2.1")
	long := loginLimiterKey(strings.Repeat("a", 1<<20), "192.0.2.1")
	if len(long) != len(short) {
		t.Fatalf("key sizes %d and %d; want the same", len(long), len(short))
	}
	if loginLimiterKey(" Admin ", "192.0.2.1") != short {
		t.Fatal("the key no longer folds case and space")
	}
}
