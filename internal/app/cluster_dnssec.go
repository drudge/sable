package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/drudge/sable/internal/auth"
	"github.com/drudge/sable/internal/zone"
)

// clusterDNSSECKeyState is one signed zone's key state as it crosses to a
// replica: the encoded state exactly as the primary's vault keeps it, private
// keys included. The snapshot it rides in is sealed on disk and reaches only
// members that prove themselves with their own keys.
type clusterDNSSECKeyState struct {
	Zone      string `toml:"zone"`
	Algorithm string `toml:"algorithm"`
	State     string `toml:"state"`
}

// setDNSSECKeys has the replicator carry the key state of every signed zone,
// so replicas sign with the primary's keys instead of making their own.
func (replicator *clusterStateReplicator) setDNSSECKeys(vault dnssecVault) {
	replicator.dnssecKeys = vault
}

// captureDNSSECKeys reads the key state of every signed primary zone. A zone
// whose state is not there yet is left out: it is created when the zone is
// first signed, and the next snapshot carries it.
func (replicator *clusterStateReplicator) captureDNSSECKeys(ctx context.Context, zones []zone.Zone) ([]clusterDNSSECKeyState, error) {
	if replicator.dnssecKeys == nil {
		return nil, nil
	}
	states := make([]clusterDNSSECKeyState, 0)
	for _, signed := range zones {
		if signed.Type != "primary" || !signed.DNSSEC {
			continue
		}
		encoded, err := replicator.dnssecKeys.Get(ctx, dnssecStateSecretName(signed.Name, signed.DNSSECAlgorithm))
		if errors.Is(err, auth.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read DNSSEC key state for zone %q: %w", signed.Name, err)
		}
		states = append(states, clusterDNSSECKeyState{Zone: signed.Name, Algorithm: signed.DNSSECAlgorithm, State: string(encoded)})
	}
	return states, nil
}

// storeReplicatedDNSSECKeys banks the primary's key state in this node's
// vault before the zones are applied, so signing them finds the keys their
// DNSKEY records name. It then strips the state from the snapshot, which
// leaves it out of the configuration comparison. State for zones the primary
// no longer signs is kept, as the primary keeps its own.
func (replicator *clusterStateReplicator) storeReplicatedDNSSECKeys(ctx context.Context, runtimeConfiguration *clusterRuntimeConfiguration) error {
	defer func() { runtimeConfiguration.DNSSECKeys = nil }()
	if replicator.dnssecKeys == nil {
		return nil
	}
	for _, replicated := range runtimeConfiguration.DNSSECKeys {
		name := dnssecStateSecretName(replicated.Zone, replicated.Algorithm)
		stored, err := replicator.dnssecKeys.Get(ctx, name)
		if err != nil && !errors.Is(err, auth.ErrNotFound) {
			return fmt.Errorf("read DNSSEC key state for zone %q: %w", replicated.Zone, err)
		}
		if err == nil && bytes.Equal(stored, []byte(replicated.State)) {
			continue
		}
		if err := replicator.dnssecKeys.Put(ctx, name, []byte(replicated.State)); err != nil {
			return fmt.Errorf("store replicated DNSSEC key state for zone %q: %w", replicated.Zone, err)
		}
	}
	return nil
}
