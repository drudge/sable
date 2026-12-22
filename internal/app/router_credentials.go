package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/drudge/sable/internal/opnsense"
	"github.com/drudge/sable/internal/unifi"
)

// Vault entries holding router credentials. They are sealed with the node's
// secret key and never written to TOML.
const (
	unifiCredentialSecret    = "unifi:credentials"
	opnsenseCredentialSecret = "opnsense:credentials"
)

type secretVault interface {
	Put(context.Context, string, []byte) error
	Get(context.Context, string) ([]byte, error)
}

// routerCredentialStore reads and writes one router's credentials through the
// encrypted secret vault, mirroring how ACME provider credentials are handled.
type routerCredentialStore[C routerCredentials] struct {
	vault secretVault
	// secret names the vault entry.
	secret string
	// name is the router's name in errors, such as "UniFi".
	name string
	// incomplete is the error for credentials that cannot sign in.
	incomplete string
}

// unifiCredentialStore holds the UniFi controller's API key or local account.
type unifiCredentialStore = routerCredentialStore[unifi.Credentials]

// opnsenseCredentialStore holds the OPNsense API key and secret.
type opnsenseCredentialStore = routerCredentialStore[opnsense.Credentials]

func newUniFiCredentialStore(vault secretVault) *unifiCredentialStore {
	return &unifiCredentialStore{
		vault: vault, secret: unifiCredentialSecret, name: "UniFi",
		incomplete: "an API key or a local account username and password are required",
	}
}

func newOPNsenseCredentialStore(vault secretVault) *opnsenseCredentialStore {
	return &opnsenseCredentialStore{
		vault: vault, secret: opnsenseCredentialSecret, name: "OPNsense",
		incomplete: "an API key and its secret are required",
	}
}

// Replace stores exactly what it is given, discarding anything held before. The
// wizard uses this when the operator switches authentication modes.
func (store *routerCredentialStore[C]) Replace(ctx context.Context, credentials C) error {
	if store == nil || store.vault == nil {
		return errors.New("secret vault is unavailable")
	}
	if !credentials.Configured() {
		return errors.New(store.incomplete)
	}
	encoded, err := json.Marshal(credentials)
	if err != nil {
		return fmt.Errorf("encode %s credentials: %w", store.name, err)
	}
	if err := store.vault.Put(ctx, store.secret, encoded); err != nil {
		return fmt.Errorf("store %s credentials: %w", store.name, err)
	}
	return nil
}

// Clear retires the stored credentials. The vault has no delete, so an empty
// payload is written instead: it fails Configured() and therefore reads back as
// "not set up".
func (store *routerCredentialStore[C]) Clear(ctx context.Context) error {
	if store == nil || store.vault == nil {
		return errors.New("secret vault is unavailable")
	}
	if err := store.vault.Put(ctx, store.secret, []byte("{}")); err != nil {
		return fmt.Errorf("clear %s credentials: %w", store.name, err)
	}
	return nil
}

// Get returns the stored credentials. A missing or unreadable entry reports
// false rather than an error so callers can present setup guidance.
func (store *routerCredentialStore[C]) Get(ctx context.Context) (C, bool) {
	var credentials C
	if store == nil || store.vault == nil {
		return credentials, false
	}
	encoded, err := store.vault.Get(ctx, store.secret)
	if err != nil {
		return credentials, false
	}
	if json.Unmarshal(encoded, &credentials) != nil || !credentials.Configured() {
		var none C
		return none, false
	}
	return credentials, true
}
