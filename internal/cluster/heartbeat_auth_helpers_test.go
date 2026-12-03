package cluster

import (
	"crypto/ed25519"
	"testing"
)

// signedProof is the proof sender attaches to a heartbeat it sends to a
// member holding statusKey.
func signedProof(sender *Service, statusKey string, heartbeat Heartbeat) HeartbeatProof {
	return HeartbeatProof{
		HMAC:          heartbeatSignature(statusKey, heartbeat),
		NodeSignature: nodeHeartbeatSignature(sender.signingKey, heartbeat),
		NodeKey:       sender.signingPublic,
		PQSignature:   nodePQHeartbeatSignature(sender.pqSigningKey, heartbeat),
		PQKey:         sender.pqSigningPublic,
	}
}

// forgeMemberSigningKey makes service list a key for nodeID that nodeID does
// not hold, so every heartbeat from it fails authentication.
func forgeMemberSigningKey(t *testing.T, service *Service, nodeID string) {
	t.Helper()
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for index := range service.manifest.Nodes {
		if service.manifest.Nodes[index].ID == nodeID {
			service.manifest.Nodes[index].SigningKey = encodeSigningKey(public)
			return
		}
	}
	t.Fatalf("no member %s", nodeID)
}
