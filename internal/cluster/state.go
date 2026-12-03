package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/drudge/sable/internal/faultinject"
)

const (
	stateSnapshotPrefix = "state-"
	stateSnapshotSuffix = ".snapshot"
)

type captureFlight struct {
	done chan struct{}
	err  error
}

// StateReplicator captures and applies the application state governed by the
// cluster. Implementations must keep node-local listener, storage, and secret
// bootstrap settings outside the snapshot.
type StateReplicator interface {
	Capture(context.Context) ([]byte, error)
	Apply(context.Context, []byte) error
}

// RecoveryPreparer is implemented by a StateReplicator whose state needs
// adjusting before a replica takes over for an unavailable primary. The
// primary may have made changes no replica received, and anything it handed
// out for them, such as SOA serials, must not be issued again.
type RecoveryPreparer interface {
	PrepareRecovery(context.Context) error
}

func (service *Service) refreshPrimaryState(ctx context.Context) error {
	primary, err := service.primaryCaptureAllowed()
	if err != nil {
		return err
	}
	if !primary {
		return nil
	}
	service.captureMu.Lock()
	if flight := service.captureFlight; flight != nil {
		service.captureMu.Unlock()
		select {
		case <-flight.done:
			return flight.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	flight := &captureFlight{done: make(chan struct{})}
	service.captureFlight = flight
	service.captureMu.Unlock()

	flight.err = service.refreshPrimaryStateLeader(ctx)
	service.captureMu.Lock()
	service.captureFlight = nil
	close(flight.done)
	service.captureMu.Unlock()
	return flight.err
}

func (service *Service) primaryCaptureAllowed() (bool, error) {
	service.mu.RLock()
	defer service.mu.RUnlock()
	if service.manifest == nil {
		return false, ErrNotInitialized
	}
	return service.manifest.PrimaryID == service.nodeID, nil
}

func (service *Service) refreshPrimaryStateLeader(ctx context.Context) error {
	service.mu.RLock()
	if service.manifest == nil {
		service.mu.RUnlock()
		return ErrNotInitialized
	}
	if service.manifest.PrimaryID != service.nodeID {
		service.mu.RUnlock()
		return nil
	}
	clusterID := service.manifest.ClusterID
	stateDigest := service.manifest.StateDigest
	service.mu.RUnlock()
	contents, digest, err := service.captureState(ctx)
	if err != nil {
		return err
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.manifest == nil {
		return ErrNotInitialized
	}
	if service.manifest.PrimaryID != service.nodeID {
		return nil
	}
	if service.manifest.ClusterID != clusterID || service.manifest.StateDigest != stateDigest {
		return nil
	}
	memberIndex := slices.IndexFunc(service.manifest.Nodes, func(node member) bool { return node.ID == service.nodeID })
	localAddresses := []string(nil)
	if memberIndex >= 0 {
		localAddresses = effectiveDNSAddresses(service.manifest.Nodes[memberIndex].Addresses, service.dnsListeners)
	}
	identityChanged := memberIndex >= 0 && (service.manifest.Nodes[memberIndex].Name != service.nodeName ||
		service.manifest.Nodes[memberIndex].AdvertiseURL != service.advertiseURL ||
		service.manifest.Nodes[memberIndex].TrustAnchor != string(service.localTrustAnchorPEM) ||
		service.manifest.Nodes[memberIndex].Version != service.version ||
		service.manifest.Nodes[memberIndex].SigningKey != service.signingPublic ||
		service.manifest.Nodes[memberIndex].PQSigningKey != service.pqSigningPublic ||
		!slices.Equal(service.manifest.Nodes[memberIndex].Addresses, localAddresses))
	// The primary must always carry the primary role in its own entry. Nothing
	// else restores it, so heal a role that was flipped out from under us (for
	// example by an enrollment that claimed this node id) rather than leaving the
	// node blocked from its own control plane.
	roleChanged := memberIndex >= 0 && service.manifest.Nodes[memberIndex].Role != RolePrimary
	stateChanged := digest != "" && service.manifest.StateDigest != digest
	if service.snapshotUnreadable && digest != "" && !stateChanged {
		// Startup could not open the snapshot this primary serves, so
		// members could not sync. Writing the same state again seals it
		// under this node's own key.
		if err := writeStateSnapshot(service.directory, digest, contents, service.sealer); err != nil {
			return err
		}
		service.snapshotUnreadable = false
	}
	if !identityChanged && !stateChanged && !roleChanged {
		return nil
	}
	if stateChanged {
		if err := writeStateSnapshot(service.directory, digest, contents, service.sealer); err != nil {
			return err
		}
	}
	candidate := cloneManifest(service.manifest)
	candidate.Generation++
	candidate.UpdatedAt = service.clock()
	if stateChanged {
		candidate.StateDigest = digest
	}
	if identityChanged {
		candidate.Nodes[memberIndex].Name = service.nodeName
		candidate.Nodes[memberIndex].AdvertiseURL = service.advertiseURL
		candidate.Nodes[memberIndex].TrustAnchor = string(service.localTrustAnchorPEM)
		candidate.Nodes[memberIndex].Version = service.version
		candidate.Nodes[memberIndex].Addresses = localAddresses
		candidate.Nodes[memberIndex].SigningKey = service.signingPublic
		candidate.Nodes[memberIndex].PQSigningKey = service.pqSigningPublic
	}
	if roleChanged {
		candidate.Nodes[memberIndex].Role = RolePrimary
	}
	if err := writeManifest(service.directory, candidate); err != nil {
		return err
	}
	service.manifest = candidate
	return cleanupStateSnapshots(service.directory, candidate.StateDigest)
}

func (service *Service) captureState(ctx context.Context) ([]byte, string, error) {
	if service.replicator == nil {
		return nil, "", nil
	}
	contents, err := service.replicator.Capture(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("capture cluster state: %w", err)
	}
	digest := stateDigest(contents)
	return contents, digest, nil
}

func (service *Service) applyState(ctx context.Context, digest string, contents []byte) error {
	if digest == "" {
		return nil
	}
	if !validStateDigest(digest) || stateDigest(contents) != digest {
		return errors.New("cluster state snapshot digest is invalid")
	}
	if service.replicator == nil {
		return errors.New("cluster state replication is not configured")
	}
	if err := writeStateSnapshot(service.directory, digest, contents, service.sealer); err != nil {
		return err
	}
	if err := service.replicator.Apply(ctx, contents); err != nil {
		return fmt.Errorf("apply cluster state: %w", err)
	}
	return nil
}

func stateDigest(contents []byte) string {
	digest := sha256.Sum256(contents)
	return hex.EncodeToString(digest[:])
}

func validStateDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func stateSnapshotPath(directory, digest string) string {
	return filepath.Join(directory, stateSnapshotPrefix+digest+stateSnapshotSuffix)
}

// writeStateSnapshot keeps the snapshot this node serves to members and
// enrollments. The snapshot carries every replicated secret (TSIG, UniFi,
// DDNS, OIDC, abuse.ch, alert and push keys), so it is sealed with the
// node's vault key; the digest and file name still come from the plaintext,
// which is what the wire protocol compares.
func writeStateSnapshot(directory, digest string, contents []byte, sealer Sealer) error {
	if !validStateDigest(digest) || stateDigest(contents) != digest {
		return errors.New("refuse to persist cluster state with an invalid digest")
	}
	if err := faultinject.CheckWrite("write cluster state snapshot"); err != nil {
		return err
	}
	path := stateSnapshotPath(directory, digest)
	if existing, err := os.ReadFile(path); err == nil {
		// A file this node cannot open, such as one sealed under another
		// vault key that a restore brought back, is replaced: contents
		// already match the digest, which is all the file has to prove.
		plaintext, legacy, openErr := openFile(sealer, stateSnapshotLabel(digest), existing)
		if openErr == nil && !legacy && stateDigest(plaintext) == digest {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read cluster state snapshot: %w", err)
	}
	sealed, err := sealFile(sealer, stateSnapshotLabel(digest), contents)
	if err != nil {
		return fmt.Errorf("seal cluster state snapshot: %w", err)
	}
	return writeFileAtomic(path, sealed)
}

func stateSnapshotLabel(digest string) string { return stateSnapshotPrefix + digest }

func readStateSnapshot(directory, digest string, sealer Sealer) ([]byte, error) {
	if digest == "" {
		return nil, nil
	}
	if !validStateDigest(digest) {
		return nil, errors.New("cluster manifest contains an invalid state digest")
	}
	stored, err := os.ReadFile(stateSnapshotPath(directory, digest))
	if err != nil {
		return nil, fmt.Errorf("read cluster state snapshot: %w", err)
	}
	contents, legacy, err := openFile(sealer, stateSnapshotLabel(digest), stored)
	if err != nil {
		return nil, fmt.Errorf("open cluster state snapshot: %w", err)
	}
	if stateDigest(contents) != digest {
		return nil, errors.New("cluster state snapshot does not match its manifest digest")
	}
	if legacy {
		// Written before snapshots were sealed: seal it now so the secrets
		// stop sitting in the clear.
		if err := writeStateSnapshot(directory, digest, contents, sealer); err != nil {
			return nil, err
		}
	}
	return contents, nil
}

func cleanupStateSnapshots(directory, keepDigest string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return fmt.Errorf("list cluster state snapshots: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, stateSnapshotPrefix) || !strings.HasSuffix(name, stateSnapshotSuffix) {
			continue
		}
		if name == stateSnapshotPrefix+keepDigest+stateSnapshotSuffix {
			continue
		}
		if err := os.Remove(filepath.Join(directory, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove obsolete cluster state snapshot: %w", err)
		}
	}
	return syncDirectory(directory)
}
