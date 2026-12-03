package cluster

import (
	"context"
	"crypto/ed25519"
	"testing"
)

// A node that joins sends its ML-DSA key beside its Ed25519 key, and the
// enrollment token vouches for both, so a new member signs with both from
// its first heartbeat.
func TestPQSigningKeyIsRecordedAtEnrollment(t *testing.T) {
	primary, replica := joinedClusterServices(t)
	entry, _ := manifestMember(primary.manifest, replica.nodeID)
	if entry.PQSigningKey == "" || entry.PQSigningKey != replica.pqSigningPublic {
		t.Fatalf("enrolled PQ key = %.16q; want the replica's", entry.PQSigningKey)
	}
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatalf("replica signing with both keys refused: %v", err)
	}
	if self, _ := manifestMember(primary.manifest, primary.nodeID); self.PQSigningKey != primary.pqSigningPublic {
		t.Fatal("the primary does not list its own PQ key")
	}
}

// A member that joined before ML-DSA keys keeps working with its Ed25519
// key alone until it offers an ML-DSA key under that Ed25519 key. From then
// on both signatures are required, so dropping the ML-DSA one is refused.
func TestUpgradedMemberPQKeyIsRecordedThenRequired(t *testing.T) {
	primary, replica := joinedClusterServices(t)
	clearMemberPQSigningKey(t, primary, replica.nodeID)
	statusKey := primary.manifest.StatusKey

	older := heartbeatFrom(replica, primary)
	proof := signedProof(replica, statusKey, older)
	proof.PQSignature, proof.PQKey = "", ""
	if _, err := primary.SynchronizeWithProof(context.Background(), older, proof); err != nil {
		t.Fatalf("heartbeat from a release without PQ keys refused: %v", err)
	}
	if entry, _ := manifestMember(primary.manifest, replica.nodeID); entry.PQSigningKey != "" {
		t.Fatal("a PQ key was recorded from a heartbeat that offered none")
	}

	upgraded := heartbeatFrom(replica, primary)
	if _, err := primary.SynchronizeWithProof(context.Background(), upgraded, signedProof(replica, statusKey, upgraded)); err != nil {
		t.Fatalf("upgraded heartbeat refused: %v", err)
	}
	if entry, _ := manifestMember(primary.manifest, replica.nodeID); entry.PQSigningKey != replica.pqSigningPublic {
		t.Fatal("the upgraded member's PQ key was not recorded")
	}

	stripped := heartbeatFrom(replica, primary)
	proof = signedProof(replica, statusKey, stripped)
	proof.PQSignature = ""
	if _, err := primary.SynchronizeWithProof(context.Background(), stripped, proof); err == nil {
		t.Fatal("a heartbeat without the ML-DSA signature was accepted after the PQ key was recorded")
	}
}

// Both signatures must hold: a valid ML-DSA signature does not make up for a
// wrong Ed25519 one, and the other way around.
func TestHeartbeatNeedsBothSignatures(t *testing.T) {
	primary, replica := joinedClusterServices(t)
	statusKey := primary.manifest.StatusKey
	_, otherEd, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherPQ, err := derivePQSigningKey(otherEd)
	if err != nil {
		t.Fatal(err)
	}

	badEd := heartbeatFrom(replica, primary)
	proof := signedProof(replica, statusKey, badEd)
	proof.NodeSignature = nodeHeartbeatSignature(otherEd, badEd)
	if _, err := primary.SynchronizeWithProof(context.Background(), badEd, proof); err == nil {
		t.Fatal("a wrong Ed25519 signature was accepted beside a valid ML-DSA one")
	}

	badPQ := heartbeatFrom(replica, primary)
	proof = signedProof(replica, statusKey, badPQ)
	proof.PQSignature = nodePQHeartbeatSignature(otherPQ, badPQ)
	if _, err := primary.SynchronizeWithProof(context.Background(), badPQ, proof); err == nil {
		t.Fatal("a wrong ML-DSA signature was accepted beside a valid Ed25519 one")
	}
}

// The ML-DSA key is derived from the sealed Ed25519 seed, so it is the same
// after a restart and nothing new is written to disk.
func TestPQSigningKeyIsDerivedFromTheSigningKey(t *testing.T) {
	directory := t.TempDir()
	sealer := newTestSealer(t)
	key, err := loadOrCreateSigningKey(directory, sealer, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := derivePQSigningKey(key)
	if err != nil {
		t.Fatal(err)
	}
	again, err := loadOrCreateSigningKey(directory, sealer, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := derivePQSigningKey(again)
	if err != nil {
		t.Fatal(err)
	}
	if !first.PublicKey().Equal(second.PublicKey()) {
		t.Fatal("the PQ signing key changed across restarts")
	}
	if string(first.Bytes()) == string(key.Seed()) {
		t.Fatal("the PQ seed is the Ed25519 seed itself")
	}
}

func clearMemberPQSigningKey(t *testing.T, service *Service, nodeID string) {
	t.Helper()
	for index := range service.manifest.Nodes {
		if service.manifest.Nodes[index].ID == nodeID {
			service.manifest.Nodes[index].PQSigningKey = ""
			return
		}
	}
	t.Fatalf("no member %s", nodeID)
}
