package web

import (
	"time"

	"github.com/drudge/sable/internal/oidc"
)

const (
	// ssoStateTTL bounds how long a half-finished sign-in stays redeemable.
	// Ten minutes is long enough to approve a passkey prompt or type a
	// one-time code, and short enough that an abandoned attempt is not left
	// lying around.
	ssoStateTTL          = 10 * time.Minute
	maxSSOState          = 16384
	maxSSOStatePerClient = 64
)

// ssoStateStore holds the per-sign-in secrets between the redirect out to the
// provider and the callback that comes back.
//
// It is deliberately in memory rather than in the browser. The PKCE verifier
// is what proves the callback belongs to the browser that started, so handing
// it to that browser and trusting it to hand it back would defeat the point.
// The browser only carries a lookup key. A restart loses in-flight sign-ins,
// which is the same behaviour the sign-in form already has.
type ssoStateStore struct {
	*oneTimeStore[oidc.Request]
}

func newSSOStateStore() *ssoStateStore {
	return &ssoStateStore{newOneTimeStore[oidc.Request](ssoStateTTL, maxSSOState, maxSSOStatePerClient)}
}
