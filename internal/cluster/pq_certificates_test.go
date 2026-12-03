package cluster

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/drudge/sable/internal/certificates"
)

// useClassicalClusterPKI gives service a generated cluster PKI as a release
// before ML-DSA certificates left it, and an upgrader that adds ML-DSA
// certificates to it. It returns how many times the upgrader ran.
func useClassicalClusterPKI(t *testing.T, service *Service) *int {
	t.Helper()
	directory := t.TempDir()
	manager := certificates.New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), directory)
	generated, err := manager.GenerateClusterPKI(context.Background(), certificates.ClusterPKIOptions{
		NodeName: service.nodeName, Names: []string{service.nodeName + ".example"}, StorageDirectory: "pki", ValidFor: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(directory, generated.CAFile)
	certificateFile := filepath.Join(directory, generated.CertificateFile)
	keyFile := filepath.Join(directory, generated.PrivateKeyFile)
	anchor, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(anchor)
	classical := pem.EncodeToMemory(block)
	if err := os.WriteFile(caFile, classical, 0o600); err != nil {
		t.Fatal(err)
	}
	pqCertificate, pqKey := certificates.PQCompanionPaths(certificateFile, keyFile)
	os.Remove(pqCertificate)
	os.Remove(pqKey)
	runs := new(int)
	service.mu.Lock()
	service.configuredTrustAnchorFile = caFile
	service.localTrustAnchorPEM = classical
	service.mu.Unlock()
	service.SetPQCertificateUpgrader(func(ctx context.Context) error {
		*runs++
		return manager.AddClusterPQ(ctx, caFile, certificateFile, keyFile)
	})
	return runs
}

func pqStates(t *testing.T, service *Service) map[string]string {
	t.Helper()
	status, err := service.PQCertificates()
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, node := range status.Nodes {
		states[node.Name] = node.State
	}
	return states
}

// Turning ML-DSA certificates on waits for every member to run a release
// that reads them, and only the primary can do it.
func TestPQCertificatesWaitForEveryMember(t *testing.T) {
	primary, replica := joinedClusterServices(t)
	clearMemberPQSigningKey(t, primary, replica.nodeID)
	status, err := primary.PQCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(status.Outdated, []string{"dns-2"}) || status.Enabled {
		t.Fatalf("status = %+v; want dns-2 outdated", status)
	}
	if err := primary.EnablePQCertificates(context.Background()); !errors.Is(err, ErrMembersOutdated) {
		t.Fatalf("enable with an outdated member: %v", err)
	}
	if primary.manifest.PQCertificates {
		t.Fatal("the flag was set while a member is outdated")
	}
	if err := replica.EnablePQCertificates(context.Background()); !errors.Is(err, ErrNotPrimary) {
		t.Fatalf("enable on a replica: %v", err)
	}
}

// One click on the primary upgrades its own certificates at once, and
// publishes its new anchor so replicas start asking it for the ML-DSA
// certificate.
func TestPQCertificatesUpgradeThePrimaryAtOnce(t *testing.T) {
	primary, _ := joinedClusterServices(t)
	runs := useClassicalClusterPKI(t, primary)
	if err := primary.refreshPrimaryState(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := pqStates(t, primary)["dns-1"]; got != PQCertificateClassical {
		t.Fatalf("primary before = %s", got)
	}
	// Nothing happens before the cluster asks.
	primary.upgradePQCertificatesOnce(context.Background())
	if *runs != 0 {
		t.Fatal("the primary upgraded before the cluster asked")
	}
	if err := primary.EnablePQCertificates(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := pqStates(t, primary)["dns-1"]; got != PQCertificateMLDSA {
		t.Fatalf("primary after enabling = %s; want it upgraded at once", got)
	}
	if primary.localTrustRestartRequired() {
		t.Fatal("the upgrade left the primary asking for a restart")
	}
	primary.upgradePQCertificatesOnce(context.Background())
	if *runs != 1 {
		t.Fatalf("upgrade ran %d times; want once", *runs)
	}
}

// A replica upgrades once it syncs the flag, and its next heartbeat puts its
// new anchor in the manifest.
func TestPQCertificatesReachReplicas(t *testing.T) {
	primary, replica := joinedClusterServices(t)
	runs := useClassicalClusterPKI(t, replica)
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	replica.upgradePQCertificatesOnce(context.Background())
	if *runs != 0 {
		t.Fatal("a replica upgraded before the cluster asked")
	}
	if got := pqStates(t, primary)["dns-2"]; got != PQCertificateClassical {
		t.Fatalf("replica before = %s", got)
	}
	if err := primary.EnablePQCertificates(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	replica.upgradePQCertificatesOnce(context.Background())
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := pqStates(t, primary)
	if got["dns-2"] != PQCertificateMLDSA || got["dns-1"] != PQCertificatePublic {
		t.Fatalf("states after the replica synced = %v", got)
	}
	if replica.localTrustRestartRequired() {
		t.Fatal("the upgrade left the replica asking for a restart")
	}
	replica.upgradePQCertificatesOnce(context.Background())
	if *runs != 1 {
		t.Fatalf("upgrade ran %d times; want once", *runs)
	}
}

// A node whose certificate Sable didn't issue is left as it is, and isn't
// tried again every minute.
func TestPQCertificatesSkipNodesWithoutAGeneratedPKI(t *testing.T) {
	primary, _ := joinedClusterServices(t)
	runs := 0
	primary.mu.Lock()
	primary.configuredTrustAnchorFile = "imported.pem"
	primary.mu.Unlock()
	primary.SetPQCertificateUpgrader(func(context.Context) error {
		runs++
		return certificates.ErrNotGeneratedClusterPKI
	})
	if err := primary.EnablePQCertificates(context.Background()); err != nil {
		t.Fatal(err)
	}
	primary.upgradePQCertificatesOnce(context.Background())
	if runs != 1 {
		t.Fatalf("upgrader ran %d times; want once", runs)
	}
}
