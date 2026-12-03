package cluster

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"slices"
	"time"

	"github.com/drudge/sable/internal/certificates"
)

// PQCertificateUpgrader adds ML-DSA certificates to this node's own cluster
// PKI and starts serving them to peers that ask (certificates.AddClusterPQ).
// It returns certificates.ErrNotGeneratedClusterPKI when the node's HTTPS
// certificate is not one Sable generated, which leaves the node as it is.
type PQCertificateUpgrader func(ctx context.Context) error

// SetPQCertificateUpgrader installs the upgrade this node runs once the
// primary turns ML-DSA certificates on.
func (service *Service) SetPQCertificateUpgrader(upgrade PQCertificateUpgrader) {
	service.mu.Lock()
	defer service.mu.Unlock()
	service.pqUpgrader = upgrade
}

// The states of one node's certificates in PQCertificateStatus.
const (
	// PQCertificateMLDSA is a node whose published CA includes an ML-DSA CA.
	PQCertificateMLDSA = "mldsa"
	// PQCertificateClassical is a node with only a classical CA.
	PQCertificateClassical = "classical"
	// PQCertificatePublic is a node with a publicly trusted certificate,
	// which Sable doesn't issue and so can't upgrade.
	PQCertificatePublic = "public"
)

// PQCertificateStatus is where the cluster stands on ML-DSA certificates.
type PQCertificateStatus struct {
	// Enabled is set once the primary turned ML-DSA certificates on.
	Enabled bool
	// Outdated names the members still on a release without ML-DSA
	// support. Turning ML-DSA certificates on waits for them, because a
	// release before it can't read an ML-DSA CA in another node's entry.
	Outdated []string
	Nodes    []PQCertificateNode
}

// PQCertificateNode is one member's certificate state.
type PQCertificateNode struct {
	ID    string
	Name  string
	State string
}

// PQCertificates reports where the cluster stands on ML-DSA certificates.
func (service *Service) PQCertificates() (PQCertificateStatus, error) {
	service.mu.RLock()
	defer service.mu.RUnlock()
	if service.manifest == nil {
		return PQCertificateStatus{}, ErrNotInitialized
	}
	status := PQCertificateStatus{Enabled: service.manifest.PQCertificates}
	for _, node := range service.manifest.Nodes {
		// A member records an ML-DSA signing key only from a release that
		// also reads ML-DSA certificates, so it marks the release.
		if node.PQSigningKey == "" {
			status.Outdated = append(status.Outdated, node.Name)
		}
		state := PQCertificateClassical
		switch {
		case node.TrustAnchor == "":
			state = PQCertificatePublic
		case certificates.ContainsMLDSA([]byte(node.TrustAnchor)):
			state = PQCertificateMLDSA
		}
		status.Nodes = append(status.Nodes, PQCertificateNode{ID: node.ID, Name: node.Name, State: state})
	}
	return status, nil
}

// ErrMembersOutdated means a member still runs a release that can't read
// ML-DSA certificates.
var ErrMembersOutdated = errors.New("update every node to this release before turning on post-quantum certificates")

// EnablePQCertificates turns ML-DSA certificates on for the whole cluster.
// Only the primary can, and only once every member runs a release that
// reads them. Each node then upgrades its own cluster PKI.
func (service *Service) EnablePQCertificates(ctx context.Context) error {
	service.mu.Lock()
	if service.manifest == nil {
		service.mu.Unlock()
		return ErrNotInitialized
	}
	if service.manifest.PrimaryID != service.nodeID {
		service.mu.Unlock()
		return ErrNotPrimary
	}
	if service.manifest.PQCertificates {
		service.mu.Unlock()
		return nil
	}
	if slices.ContainsFunc(service.manifest.Nodes, func(node member) bool { return node.PQSigningKey == "" }) {
		service.mu.Unlock()
		return ErrMembersOutdated
	}
	candidate := cloneManifest(service.manifest)
	candidate.Generation++
	candidate.UpdatedAt = service.clock()
	candidate.PQCertificates = true
	if err := writeManifest(service.directory, candidate); err != nil {
		service.mu.Unlock()
		return err
	}
	service.manifest = candidate
	service.mu.Unlock()
	if service.logger != nil {
		service.logger.Info("post-quantum cluster certificates turned on")
	}
	// The primary upgrades its own certificates now rather than at its
	// next tick, so the Cluster page shows the change straight away.
	service.upgradePQCertificatesOnce(ctx)
	return nil
}

const pqCertificateTick = time.Minute

func (service *Service) maintainPQCertificates(ctx context.Context) {
	ticker := time.NewTicker(pqCertificateTick)
	defer ticker.Stop()
	for {
		service.upgradePQCertificatesOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// upgradePQCertificatesOnce upgrades this node's certificates when the
// cluster wants ML-DSA ones and this node has none yet, then publishes its
// new trust anchor: in its next heartbeat as a replica, or straight into the
// manifest as the primary. Peers ask for the ML-DSA certificate only after
// that anchor reaches them, and the node serves it from the moment the
// upgrade finishes, so no peer ever asks before it is there.
func (service *Service) upgradePQCertificatesOnce(ctx context.Context) {
	service.mu.RLock()
	wanted := service.manifest != nil && service.manifest.PQCertificates
	upgrade := service.pqUpgrader
	anchorFile := service.configuredTrustAnchorFile
	current := service.localTrustAnchorPEM
	skipped := service.pqUpgradeSkipped
	primary := service.manifest != nil && service.manifest.PrimaryID == service.nodeID
	service.mu.RUnlock()
	if !wanted || upgrade == nil || skipped || anchorFile == "" || certificates.ContainsMLDSA(current) {
		return
	}
	if err := upgrade(ctx); err != nil {
		if errors.Is(err, certificates.ErrNotGeneratedClusterPKI) {
			service.mu.Lock()
			service.pqUpgradeSkipped = true
			service.mu.Unlock()
			if service.logger != nil {
				service.logger.Info("post-quantum cluster certificates skipped on this node", "reason", err)
			}
			return
		}
		if ctx.Err() == nil && service.logger != nil {
			service.logger.Warn("add post-quantum cluster certificates", "error", err)
		}
		return
	}
	anchor, err := readConfiguredTrustAnchor(anchorFile)
	if err != nil || !certificates.ContainsMLDSA(anchor) || !keepsCertificates(anchor, current) {
		if service.logger != nil {
			service.logger.Warn("post-quantum cluster certificates left an unexpected trust anchor", "error", err)
		}
		return
	}
	service.mu.Lock()
	service.localTrustAnchorPEM = anchor
	service.mu.Unlock()
	if service.logger != nil {
		service.logger.Info("post-quantum cluster certificates added")
	}
	if primary {
		if err := service.refreshPrimaryState(ctx); err != nil && !errors.Is(err, ErrNotInitialized) && service.logger != nil {
			service.logger.Warn("publish post-quantum cluster trust anchor", "error", err)
		}
	}
}

// keepsCertificates reports whether every certificate in previous is still
// in anchor, so peers that verify this node against previous keep working.
func keepsCertificates(anchor, previous []byte) bool {
	kept := certificateBlocks(anchor)
	for _, block := range certificateBlocks(previous) {
		if !slices.ContainsFunc(kept, func(candidate []byte) bool { return bytes.Equal(candidate, block) }) {
			return false
		}
	}
	return true
}

func certificateBlocks(contents []byte) [][]byte {
	var blocks [][]byte
	for rest := contents; len(rest) > 0; {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type == "CERTIFICATE" {
			blocks = append(blocks, block.Bytes)
		}
	}
	return blocks
}
