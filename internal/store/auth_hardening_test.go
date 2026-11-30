package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/drudge/sable/internal/auth"
)

// A disabled account must not pass any of the sign-in lookups, so a correct
// password, a linked identity, or a verified email can't start a session for it.
func TestSignInLookupsRefuseDisabledAccounts(t *testing.T) {
	database := openIdentityStore(t)
	ctx := context.Background()
	now := time.Now()
	seedAdministrator(t, database)
	user, err := database.CreateFederatedUser(ctx, "casey", "Casey Jones", "casey@example.com",
		[]string{"Administrator"}, "oidc", "subject-1", "https://id.example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	lookups := func() (auth.User, auth.User, auth.User) {
		t.Helper()
		byName, err := database.UserByUsername(ctx, "casey")
		if err != nil {
			t.Fatal(err)
		}
		byIdentity, err := database.UserByIdentity(ctx, "oidc", "https://id.example.com", "subject-1")
		if err != nil {
			t.Fatal(err)
		}
		byEmail, err := database.UserByEmail(ctx, "Casey@Example.com")
		if err != nil {
			t.Fatal(err)
		}
		return byName, byIdentity, byEmail
	}
	byName, byIdentity, byEmail := lookups()
	if !byName.LoginAllowed || !byIdentity.LoginAllowed || !byEmail.LoginAllowed || byEmail.Disabled {
		t.Fatalf("enabled account: by name %v, by identity %v, by email %v (disabled %v)",
			byName.LoginAllowed, byIdentity.LoginAllowed, byEmail.LoginAllowed, byEmail.Disabled)
	}
	if err := database.SetUserDisabled(ctx, user.ID, true, now); err != nil {
		t.Fatal(err)
	}
	byName, byIdentity, byEmail = lookups()
	if byName.LoginAllowed || byIdentity.LoginAllowed || byEmail.LoginAllowed || !byEmail.Disabled {
		t.Fatalf("disabled account: by name %v, by identity %v, by email %v (disabled %v)",
			byName.LoginAllowed, byIdentity.LoginAllowed, byEmail.LoginAllowed, byEmail.Disabled)
	}
}

func TestRevokeSessionDeletesExactlyOne(t *testing.T) {
	database := openIdentityStore(t)
	ctx := context.Background()
	now := time.Now()
	admin := seedAdministrator(t, database)
	first := strings.Repeat("a", 64)
	second := "aaaaaaaaaaab" + strings.Repeat("0", 52)
	for _, hash := range []string{first, second} {
		if err := database.CreateSession(ctx, hash, admin.ID, "csrf", now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	// A shorter prefix that both share is refused and deletes nothing.
	if err := database.RevokeSession(ctx, "aaaaaaaaaaa"); err == nil {
		t.Fatal("a prefix matching two sessions was accepted")
	}
	if err := database.RevokeSession(ctx, "%"); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("RevokeSession(%%) = %v, want ErrNotFound", err)
	}
	if err := database.RevokeSession(ctx, first[:auth.SessionHashPrefixLength]); err != nil {
		t.Fatal(err)
	}
	if _, err := database.SessionByHash(ctx, first, now); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("revoked session still resolves: %v", err)
	}
	if _, err := database.SessionByHash(ctx, second, now); err != nil {
		t.Fatalf("the other session was revoked too: %v", err)
	}
}
