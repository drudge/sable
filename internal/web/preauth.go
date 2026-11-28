package web

import "time"

const (
	preAuthTokenTTL = 10 * time.Minute
	// maxPreAuthTokens is the most sign-in form tokens held at once, and
	// maxPreAuthTokensPerClient the most for one client address.
	maxPreAuthTokens          = 16384
	maxPreAuthTokensPerClient = 64
)

// preAuthTokenStore issues the one-time CSRF tokens on the setup and sign-in
// forms, which run before there is a session to hold one.
type preAuthTokenStore struct {
	*oneTimeStore[struct{}]
}

func newPreAuthTokenStore() *preAuthTokenStore {
	return &preAuthTokenStore{newOneTimeStore[struct{}](preAuthTokenTTL, maxPreAuthTokens, maxPreAuthTokensPerClient)}
}

func (store *preAuthTokenStore) issue(client string) (string, error) {
	return store.oneTimeStore.issue(client, struct{}{})
}

func (store *preAuthTokenStore) consume(token string) bool {
	_, found := store.oneTimeStore.consume(token)
	return found
}
