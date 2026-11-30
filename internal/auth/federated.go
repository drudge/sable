package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ErrNoFederatedAccount is returned when a verified identity has no Sable
// account and the provider is not permitted to create one.
var ErrNoFederatedAccount = errors.New("no Sable account is linked to that identity")

// ErrIdentityIssuer is returned by a store when a subject is linked under a
// different issuer from the one now vouching for it. A subject is only unique
// within its issuer, so the link does not answer to anyone else's.
var ErrIdentityIssuer = errors.New("identity is linked under a different issuer")

// SameIssuer compares two issuer identifiers the way discovery does, ignoring
// a trailing slash that one provider document includes and another omits.
func SameIssuer(first, second string) bool {
	return strings.TrimRight(first, "/") == strings.TrimRight(second, "/")
}

// FederatedIdentity is a sign-in the identity provider has already vouched
// for. The oidc package proves it; nothing here re-checks a signature.
//
// Subject is the only field treated as identifying. Username and Email are
// display material and a one-time linking hint, because a provider is free to
// change either one and matching on them later would hand one person another
// person's account.
type FederatedIdentity struct {
	Subject       string
	Username      string
	DisplayName   string
	Email         string
	EmailVerified bool

	// Avatar is the profile picture already downloaded for this sign-in. It is
	// nil when the caller has nothing new to store, which covers avatar sync
	// being off and a download that failed: a provider that is briefly
	// unreachable must not cost somebody the picture they already have.
	Avatar *Avatar
	// AvatarCleared says the provider no longer advertises a picture, so the
	// stored one should go. It is separate from a nil Avatar because "there is
	// no picture any more" and "there is nothing new to store" have to lead to
	// different outcomes.
	AvatarCleared bool
}

// FederatedPolicy is what the operator's configuration decided about this
// sign-in. Resolving groups into roles happens before this point, so the auth
// package stays free of any knowledge about claim shapes.
type FederatedPolicy struct {
	// Provider is the key an identity is stored under. Issuer is who vouched
	// for this sign-in, and a link only answers to the issuer it was made
	// under: moving a provider to a new hostname keeps its links only when the
	// operator says it is the same provider, which moves them over.
	Provider string
	Issuer   string

	Provision           bool
	LinkByVerifiedEmail bool
	SyncRoles           bool

	// ManagedRoles is every role the provider is allowed to grant or revoke.
	// Anything outside it was assigned by hand and is left alone.
	ManagedRoles []string
	// GrantedRoles is what this particular sign-in earns.
	GrantedRoles []string
}

// FederatedLogin turns a verified external identity into a Sable session,
// creating or linking the account as the policy allows.
func (service *Service) FederatedLogin(
	ctx context.Context,
	identity FederatedIdentity,
	policy FederatedPolicy,
	clientIP, userAgent string,
) (Credentials, error) {
	if strings.TrimSpace(identity.Subject) == "" || strings.TrimSpace(policy.Provider) == "" {
		return Credentials{}, ErrInvalidCredential
	}
	// The callback is reachable without a session, so it is rate limited the
	// same way the password form is. The key is the client alone: the subject
	// is attacker-chosen and keying on it would give each attempt its own
	// budget.
	key := "federated\x00" + clientIP
	now := service.now()
	if !service.limiter.allow(key, now) {
		if service.limiter.refuse(key, now) {
			service.audit(ctx, nil, ActionLoginLocked, clientIP, userAgent, "too many single sign-on attempts")
		}
		return Credentials{}, ErrRateLimited
	}

	user, err := service.resolveFederatedUser(ctx, identity, policy, clientIP, userAgent, now)
	if err != nil {
		service.limiter.failure(key, now)
		return Credentials{}, err
	}
	service.limiter.success(key)

	if policy.SyncRoles {
		roles, err := service.store.ReconcileManagedRoles(ctx, user.ID, policy.ManagedRoles, policy.GrantedRoles, now)
		if err != nil {
			// A refused reconcile means applying it would have left the
			// deployment with no administrator. The sign-in still proceeds
			// with the roles already on the account, because locking the
			// operator out is worse than one stale role.
			service.audit(ctx, &user.ID, "auth.federated.roles.failed", clientIP, userAgent, err.Error())
		} else {
			service.audit(ctx, &user.ID, "auth.federated.roles", clientIP, userAgent,
				fmt.Sprintf("roles now %s", strings.Join(roles, ", ")))
		}
	}
	if err := service.store.UpdateFederatedProfile(ctx, user.ID, identity.DisplayName, identity.Email, now); err != nil {
		service.audit(ctx, &user.ID, "auth.federated.profile.failed", clientIP, userAgent, err.Error())
	}
	service.syncFederatedAvatar(ctx, user, identity, clientIP, userAgent, now)
	if err := service.store.TouchIdentity(ctx, policy.Provider, policy.Issuer, identity.Subject, now); err != nil {
		service.audit(ctx, &user.ID, "auth.federated.touch.failed", clientIP, userAgent, err.Error())
	}

	// Web access is checked after reconciliation, because the roles this
	// sign-in just granted are what may have provided it.
	grants, err := service.store.GrantsForUser(ctx, user.ID, SurfaceWeb)
	if err != nil {
		return Credentials{}, err
	}
	if len(grants) == 0 {
		service.audit(ctx, &user.ID, ActionFederatedDenied, clientIP, userAgent,
			"account has no role granting console access")
		return Credentials{}, ErrForbidden
	}

	credentials, err := service.newSession(ctx, user.ID, now)
	service.audit(ctx, &user.ID, "auth.federated.login", clientIP, userAgent,
		fmt.Sprintf("session created through %s", policy.Provider))
	return credentials, err
}

// syncFederatedAvatar stores or removes the profile picture the provider
// asserts. Every failure is recorded and swallowed: a picture is decoration,
// and refusing a sign-in over one would turn a provider's broken image host
// into an outage for the console.
func (service *Service) syncFederatedAvatar(
	ctx context.Context,
	user User,
	identity FederatedIdentity,
	clientIP, userAgent string,
	now time.Time,
) {
	switch {
	case identity.Avatar != nil:
		if identity.Avatar.ETag != "" && identity.Avatar.ETag == user.AvatarETag {
			// The same image as last time. Rewriting it would churn the row
			// and hand every browser a fresh tag for bytes it already has.
			return
		}
		if err := service.store.SaveAvatar(ctx, user.ID, *identity.Avatar, now); err != nil {
			service.audit(ctx, &user.ID, "auth.federated.avatar.failed", clientIP, userAgent, err.Error())
			return
		}
		service.audit(ctx, &user.ID, "auth.federated.avatar", clientIP, userAgent,
			fmt.Sprintf("stored profile picture from %s", identity.Avatar.SourceURL))
	case identity.AvatarCleared && user.AvatarETag != "":
		if err := service.store.DeleteAvatar(ctx, user.ID, now); err != nil {
			service.audit(ctx, &user.ID, "auth.federated.avatar.failed", clientIP, userAgent, err.Error())
			return
		}
		service.audit(ctx, &user.ID, "auth.federated.avatar", clientIP, userAgent,
			"removed profile picture; the provider no longer advertises one")
	}
}

// Avatar returns the profile picture stored for an account, which is only ever
// the caller's own: the console renders it into a page that already names the
// person, and reading somebody else's is not something any page needs.
func (service *Service) Avatar(ctx context.Context, principal Principal) (Avatar, error) {
	if principal.UserID == 0 {
		return Avatar{}, ErrUnauthorized
	}
	return service.store.Avatar(ctx, principal.UserID)
}

// resolveFederatedUser finds, links, or creates the account behind a verified
// identity, in that order of preference.
func (service *Service) resolveFederatedUser(
	ctx context.Context,
	identity FederatedIdentity,
	policy FederatedPolicy,
	clientIP, userAgent string,
	now time.Time,
) (User, error) {
	user, err := service.store.UserByIdentity(ctx, policy.Provider, policy.Issuer, identity.Subject)
	switch {
	case errors.Is(err, ErrIdentityIssuer):
		// Linking or provisioning from here would collide with the existing
		// link, and moving it is the operator's call, made in Settings.
		service.audit(ctx, nil, ActionFederatedDenied, clientIP, userAgent,
			fmt.Sprintf("subject is linked under another issuer, not %s", policy.Issuer))
		return User{}, ErrForbidden
	case err == nil:
		if !user.LoginAllowed {
			// LoginAllowed is false for a disabled account as well as one with
			// no console role. Either way it is not a sign-in.
			service.audit(ctx, &user.ID, ActionFederatedDenied, clientIP, userAgent, "account cannot sign in")
			return User{}, ErrForbidden
		}
		return user, nil
	case !errors.Is(err, ErrNotFound):
		return User{}, err
	}

	// A first sign-in may attach to an account that already exists, but only
	// on an address the provider says it verified. Without that check anyone
	// who can set their own email at the provider could claim any account.
	if policy.LinkByVerifiedEmail && identity.EmailVerified && strings.TrimSpace(identity.Email) != "" {
		existing, lookupErr := service.store.UserByEmail(ctx, identity.Email)
		switch {
		case lookupErr == nil:
			// A disabled account is not signed in, so it is not linked or
			// updated either. One without console access yet goes on: the
			// roles this sign-in grants are checked after reconciliation.
			if existing.Disabled {
				service.audit(ctx, &existing.ID, ActionFederatedDenied, clientIP, userAgent, "account cannot sign in")
				return User{}, ErrForbidden
			}
			if err := service.store.LinkIdentity(ctx, policy.Provider, identity.Subject, policy.Issuer, existing.ID, now); err != nil {
				service.audit(ctx, &existing.ID, "auth.federated.link.failed", clientIP, userAgent, err.Error())
				return User{}, ErrInvalidCredential
			}
			service.audit(ctx, &existing.ID, "auth.federated.link", clientIP, userAgent,
				fmt.Sprintf("linked to %s subject %s by verified email", policy.Provider, identity.Subject))
			return existing, nil
		case !errors.Is(lookupErr, ErrNotFound):
			return User{}, lookupErr
		}
	}

	if !policy.Provision {
		service.audit(ctx, nil, ActionFederatedDenied, clientIP, userAgent,
			fmt.Sprintf("%s subject %s has no linked account and provisioning is off", policy.Provider, identity.Subject))
		return User{}, ErrNoFederatedAccount
	}
	if len(policy.GrantedRoles) == 0 {
		// Creating an account with no roles produces something that cannot
		// sign in and cannot be told apart from a mapping mistake.
		service.audit(ctx, nil, ActionFederatedDenied, clientIP, userAgent,
			fmt.Sprintf("%s subject %s maps to no role", policy.Provider, identity.Subject))
		return User{}, ErrForbidden
	}
	username, err := service.availableFederatedUsername(ctx, identity)
	if err != nil {
		service.audit(ctx, nil, ActionFederatedDenied, clientIP, userAgent, err.Error())
		return User{}, err
	}
	created, err := service.store.CreateFederatedUser(
		ctx, username, identity.DisplayName, strings.ToLower(strings.TrimSpace(identity.Email)),
		policy.GrantedRoles, policy.Provider, identity.Subject, policy.Issuer, now,
	)
	if err != nil {
		return User{}, err
	}
	service.audit(ctx, &created.ID, "auth.federated.provision", clientIP, userAgent,
		fmt.Sprintf("created %q from %s subject %s with roles %s",
			username, policy.Provider, identity.Subject, strings.Join(policy.GrantedRoles, ", ")))
	return User{
		ID: created.ID, Username: created.Username, DisplayName: created.DisplayName,
		Email: created.Email, LoginAllowed: true,
	}, nil
}

// availableFederatedUsername picks a username that is free. A collision is
// ordinary rather than suspicious: two providers, or a provider and a local
// account, can easily agree on "admin" while describing different people.
func (service *Service) availableFederatedUsername(ctx context.Context, identity FederatedIdentity) (string, error) {
	base := federatedUsernameBase(identity)
	if base == "" {
		return "", errors.New("the identity provider sent nothing usable as a username")
	}
	for attempt := range 50 {
		candidate := base
		if attempt > 0 {
			suffix := strconv.Itoa(attempt + 1)
			// Keep room for the suffix rather than overrunning the limit.
			trimmed := candidate
			if len(trimmed)+len(suffix) > maximumUsername {
				trimmed = trimmed[:maximumUsername-len(suffix)]
			}
			candidate = trimmed + suffix
		}
		_, err := service.store.UserByUsername(ctx, candidate)
		if errors.Is(err, ErrNotFound) {
			return candidate, nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("could not find a free username for the new account")
}

// federatedUsernameBase reduces what the provider sent to something that
// satisfies Sable's username rules, preferring the claim an operator would
// recognise. The subject is the last resort because it is usually a UUID.
func federatedUsernameBase(identity FederatedIdentity) string {
	candidates := []string{identity.Username}
	if local, _, found := strings.Cut(identity.Email, "@"); found {
		candidates = append(candidates, local)
	}
	candidates = append(candidates, identity.DisplayName, "sso-"+identity.Subject)
	for _, candidate := range candidates {
		if sanitized := sanitizeUsername(candidate); len(sanitized) >= minimumUsername {
			return sanitized
		}
	}
	return ""
}

// sanitizeUsername maps a provider's value onto the characters Sable allows,
// dropping anything else rather than substituting, so two different inputs do
// not collapse into the same name through a shared replacement character.
func sanitizeUsername(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var builder strings.Builder
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z',
			character >= '0' && character <= '9',
			character == '.' || character == '_' || character == '-':
			builder.WriteRune(character)
		case unicode.IsSpace(character):
			builder.WriteRune('-')
		}
	}
	sanitized := strings.Trim(builder.String(), ".-_")
	if len(sanitized) > maximumUsername {
		sanitized = sanitized[:maximumUsername]
	}
	return sanitized
}

// FederatedProviderRoles reports whether every role a mapping names actually
// exists, so the console can refuse a mapping that would silently grant
// nothing. The caller passes the roles it intends to configure.
func (service *Service) FederatedProviderRoles(ctx context.Context, roles []string) error {
	missing := make([]string, 0)
	for _, role := range roles {
		if strings.TrimSpace(role) == "" {
			continue
		}
		exists, err := service.store.RolesHaveSurface(ctx, []string{role}, SurfaceWeb)
		if err != nil {
			// RolesHaveSurface reports a missing role as an error rather than
			// as a false result, so the message is surfaced as-is.
			missing = append(missing, role)
			continue
		}
		if !exists {
			missing = append(missing, role)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	slices.Sort(missing)
	return fmt.Errorf("these roles do not exist or grant no console access: %s", strings.Join(missing, ", "))
}
