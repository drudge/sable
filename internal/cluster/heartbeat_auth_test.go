package cluster

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// threeNodeCluster is a primary with two replicas, every member listing every
// other member's signing key.
func threeNodeCluster(t *testing.T) (primary, kept, removed *Service) {
	t.Helper()
	primary, _, kept, _ = fencingCluster(t)
	removed, _ = joinFencingReplica(t, primary, "dns-3")
	if err := kept.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, node := range []*Service{primary, kept, removed} {
		for _, entry := range node.manifest.Nodes {
			if entry.SigningKey == "" {
				t.Fatalf("%s lists %s without a signing key", node.nodeName, entry.Name)
			}
		}
	}
	return primary, kept, removed
}

func heartbeatFrom(sender, target *Service) Heartbeat {
	return Heartbeat{
		NodeID: sender.nodeID, AppliedGeneration: target.manifest.Generation,
		StateDigest: target.manifest.StateDigest, UpSince: sender.startedAt, SentAt: sender.nextHeartbeatTime(),
	}
}

// The audit's #13: a removed node kept the shared status key and could sign
// as any remaining member, pulling the state snapshot with every secret.
func TestRemovedNodeCannotSignAsARemainingMember(t *testing.T) {
	primary, kept, removed := threeNodeCluster(t)
	oldStatusKey := primary.manifest.StatusKey
	if err := primary.Remove(context.Background(), removed.nodeID); err != nil {
		t.Fatal(err)
	}
	if primary.manifest.StatusKey == oldStatusKey {
		t.Fatal("removing a member kept the status key")
	}

	// The removed node is told it is gone, even though it signs with the
	// status key from before the removal.
	own := heartbeatFrom(removed, primary)
	if _, err := primary.SynchronizeWithProof(context.Background(), own, signedProof(removed, oldStatusKey, own)); !errors.Is(err, ErrNodeRemoved) {
		t.Fatalf("removed node's own heartbeat = %v; want %v", err, ErrNodeRemoved)
	}

	// Posing as the member that stayed fails with the old key, with or
	// without its own node signature beside it.
	forged := heartbeatFrom(kept, primary)
	for name, proof := range map[string]HeartbeatProof{
		"status key only": {HMAC: heartbeatSignature(oldStatusKey, forged)},
		"its own key":     signedProof(removed, oldStatusKey, forged),
	} {
		configuration, err := primary.SynchronizeWithProof(context.Background(), forged, proof)
		if err == nil {
			t.Fatalf("%s: forged heartbeat accepted and answered with %d snapshot bytes", name, len(configuration.StateSnapshot))
		}
	}

	// Even the current status key no longer speaks for a member that signs.
	if _, err := primary.SynchronizeWithProof(context.Background(), forged, HeartbeatProof{HMAC: heartbeatSignature(primary.manifest.StatusKey, forged)}); err == nil {
		t.Fatal("status key alone spoke for a member with a signing key")
	}

	// The member that stayed still gets through, and learns the new key.
	if err := kept.syncFromPrimary(context.Background()); err != nil {
		t.Fatalf("remaining member refused after the rotation: %v", err)
	}
	if kept.manifest.StatusKey != primary.manifest.StatusKey {
		t.Fatal("remaining member did not learn the new status key")
	}
}

// A removed node also used to be able to claim a higher term to a member.
func TestRemovedNodeCannotClaimATerm(t *testing.T) {
	primary, kept, removed := threeNodeCluster(t)
	if err := primary.Remove(context.Background(), removed.nodeID); err != nil {
		t.Fatal(err)
	}
	if err := kept.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := kept.Snapshot()
	claim := heartbeatFrom(removed, kept)
	claim.Primary = &PrimaryClaim{Term: before.Term + 5}
	if _, err := kept.SynchronizeWithProof(context.Background(), claim, signedProof(removed, removed.manifest.StatusKey, claim)); err == nil {
		t.Fatal("removed node's primary claim was accepted")
	}
	// Nor may it claim one under another member's name.
	claim.NodeID = primary.nodeID
	if _, err := kept.SynchronizeWithProof(context.Background(), claim, signedProof(removed, removed.manifest.StatusKey, claim)); err == nil {
		t.Fatal("removed node claimed a term as the primary")
	}
	if after := kept.Snapshot(); after.Term != before.Term || after.PrimaryID != before.PrimaryID {
		t.Fatalf("claims moved the term: before %d/%s after %d/%s", before.Term, before.PrimaryID, after.Term, after.PrimaryID)
	}
}

// A member from a release before signing keys proves itself with the status
// key until it first offers a key, which is then the only thing that speaks
// for it.
func TestLegacyMemberKeyIsRecordedThenRequired(t *testing.T) {
	primary, replica := joinedClusterServices(t)
	clearMemberSigningKey(t, primary, replica.nodeID)

	legacy := heartbeatFrom(replica, primary)
	if _, err := primary.SynchronizeWithProof(context.Background(), legacy, HeartbeatProof{HMAC: heartbeatSignature(primary.manifest.StatusKey, legacy)}); err != nil {
		t.Fatalf("legacy heartbeat refused: %v", err)
	}
	if entry, _ := manifestMember(primary.manifest, replica.nodeID); entry.SigningKey != "" {
		t.Fatal("a key was recorded from a heartbeat that offered none")
	}

	upgraded := heartbeatFrom(replica, primary)
	if _, err := primary.SynchronizeWithProof(context.Background(), upgraded, signedProof(replica, primary.manifest.StatusKey, upgraded)); err != nil {
		t.Fatalf("upgraded heartbeat refused: %v", err)
	}
	if entry, _ := manifestMember(primary.manifest, replica.nodeID); entry.SigningKey != replica.signingPublic {
		t.Fatalf("recorded key = %q; want %q", entry.SigningKey, replica.signingPublic)
	}
	again := heartbeatFrom(replica, primary)
	if _, err := primary.SynchronizeWithProof(context.Background(), again, HeartbeatProof{HMAC: heartbeatSignature(primary.manifest.StatusKey, again)}); err == nil {
		t.Fatal("status key alone was accepted after the member's key was recorded")
	}
}

// A status key a removal replaced proves nothing, even for a member without
// a signing key: the removed node knows it too.
func TestRetiredStatusKeyIsRefusedForLegacyMembers(t *testing.T) {
	primary, kept, removed := threeNodeCluster(t)
	clearMemberSigningKey(t, primary, kept.nodeID)
	oldStatusKey := primary.manifest.StatusKey
	if err := primary.Remove(context.Background(), removed.nodeID); err != nil {
		t.Fatal(err)
	}
	heartbeat := heartbeatFrom(kept, primary)
	if _, err := primary.SynchronizeWithProof(context.Background(), heartbeat, HeartbeatProof{HMAC: heartbeatSignature(oldStatusKey, heartbeat)}); !errors.Is(err, errRetiredStatusKey) {
		t.Fatalf("retired status key: err = %v; want errRetiredStatusKey", err)
	}
	// The removed node signing as itself is told it was removed.
	own := heartbeatFrom(removed, primary)
	if _, err := primary.SynchronizeWithProof(context.Background(), own, HeartbeatProof{HMAC: heartbeatSignature(oldStatusKey, own)}); !errors.Is(err, ErrNodeRemoved) {
		t.Fatalf("removed node: err = %v; want ErrNodeRemoved", err)
	}
}

// Gemini's third review: the removed node claims an unkeyed member's name
// with the retired status key. #705 stopped that heartbeat pinning a key, but
// it was still accepted, so the response handed over the new status key and
// the state, and a second heartbeat signed with that key pinned the removed
// node's own signing key to the member for good.
func TestRemovedNodeCannotTakeOverAnUnkeyedMember(t *testing.T) {
	primary, kept, removed := threeNodeCluster(t)
	clearMemberSigningKey(t, primary, kept.nodeID)
	oldStatusKey := primary.manifest.StatusKey
	if err := primary.Remove(context.Background(), removed.nodeID); err != nil {
		t.Fatal(err)
	}
	forged := heartbeatFrom(kept, primary)
	response, err := primary.SynchronizeWithProof(context.Background(), forged, signedProof(removed, oldStatusKey, forged))
	if response.StatusKey != "" {
		// The second request, signed with the key the first one learned.
		second := heartbeatFrom(kept, primary)
		second.SentAt = second.SentAt.Add(time.Millisecond)
		_, _ = primary.SynchronizeWithProof(context.Background(), second, signedProof(removed, response.StatusKey, second))
	}
	if err == nil || response.StatusKey != "" {
		t.Error("the removed node's heartbeat in a remaining member's name was answered with the new status key")
	}
	if entry, _ := manifestMember(primary.manifest, kept.nodeID); entry.SigningKey != "" {
		t.Fatalf("the removed node pinned its key %q to a remaining member", entry.SigningKey)
	}
}

func clearMemberSigningKey(t *testing.T, service *Service, nodeID string) {
	t.Helper()
	for index := range service.manifest.Nodes {
		if service.manifest.Nodes[index].ID == nodeID {
			service.manifest.Nodes[index].SigningKey = ""
			return
		}
	}
	t.Fatalf("no member %s", nodeID)
}

// testSealer is an AES-GCM sealer like the vault's.
type testSealer struct{ aead cipher.AEAD }

func newTestSealer(t *testing.T) testSealer {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return testSealer{aead: aead}
}

func (sealer testSealer) Seal(label string, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, sealer.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return sealer.aead.Seal(nonce, nonce, plaintext, []byte(label)), nil
}

func (sealer testSealer) Open(label string, sealed []byte) ([]byte, error) {
	size := sealer.aead.NonceSize()
	if len(sealed) < size {
		return nil, errors.New("short")
	}
	return sealer.aead.Open(nil, sealed[:size], sealed[size:], []byte(label))
}

// The audit's #12: the snapshot on disk held every replicated secret in the
// clear.
func TestStateSnapshotIsSealedOnDisk(t *testing.T) {
	directory := t.TempDir()
	sealer := newTestSealer(t)
	secret := []byte("tsig-secret-c2VjcmV0LXRzaWcta2V5")
	contents := append([]byte(`{"tsig":"`), append(secret, []byte(`"}`)...)...)
	digest := stateDigest(contents)
	if err := writeStateSnapshot(directory, digest, contents, sealer); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(stateSnapshotPath(directory, digest))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, secret) || !bytes.HasPrefix(stored, sealedMagic) {
		t.Fatal("snapshot on disk is not sealed")
	}
	read, err := readStateSnapshot(directory, digest, sealer)
	if err != nil || !bytes.Equal(read, contents) {
		t.Fatalf("readStateSnapshot = %q, %v", read, err)
	}
	if _, err := readStateSnapshot(directory, digest, newTestSealer(t)); err == nil {
		t.Fatal("another key opened the snapshot")
	}
}

func TestLegacyPlaintextSnapshotIsResealed(t *testing.T) {
	directory := t.TempDir()
	contents := []byte(`{"legacy":"secret-in-the-clear"}`)
	digest := stateDigest(contents)
	if err := writeStateSnapshot(directory, digest, contents, nil); err != nil {
		t.Fatal(err)
	}
	sealer := newTestSealer(t)
	read, err := readStateSnapshot(directory, digest, sealer)
	if err != nil || !bytes.Equal(read, contents) {
		t.Fatalf("legacy snapshot read = %q, %v", read, err)
	}
	stored, _ := os.ReadFile(stateSnapshotPath(directory, digest))
	if !bytes.HasPrefix(stored, sealedMagic) || bytes.Contains(stored, []byte("secret-in-the-clear")) {
		t.Fatal("legacy snapshot was not resealed")
	}
}

func TestSigningKeyIsSealedAndStable(t *testing.T) {
	directory := t.TempDir()
	sealer := newTestSealer(t)
	first, err := loadOrCreateSigningKey(directory, sealer, nil)
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := os.ReadFile(filepath.Join(directory, signingKeyFileName))
	if !bytes.HasPrefix(stored, sealedMagic) || bytes.Contains(stored, first.Seed()) {
		t.Fatal("signing key is stored in the clear")
	}
	second, err := loadOrCreateSigningKey(directory, sealer, nil)
	if err != nil || !first.Equal(second) {
		t.Fatalf("signing key changed across restarts: %v", err)
	}
}

// A restore from a host with another vault key brings back a signing key and
// snapshot this node cannot open. Startup used to fail in cluster.New; now the
// key is set aside and replaced, and the snapshot is written again.
func TestUnreadableSealedFilesDoNotStopStartup(t *testing.T) {
	directory := t.TempDir()
	original, other := newTestSealer(t), newTestSealer(t)
	first, err := loadOrCreateSigningKey(directory, original, nil)
	if err != nil {
		t.Fatal(err)
	}
	replaced, err := loadOrCreateSigningKey(directory, other, nil)
	if err != nil {
		t.Fatalf("an unreadable signing key stopped startup: %v", err)
	}
	if replaced.Equal(first) {
		t.Fatal("the unreadable key came back unchanged")
	}
	if _, err := os.Stat(filepath.Join(directory, signingKeyFileName+".unreadable")); err != nil {
		t.Fatalf("the unreadable key was not set aside: %v", err)
	}
	if again, err := loadOrCreateSigningKey(directory, other, nil); err != nil || !again.Equal(replaced) {
		t.Fatalf("the new key did not stick: %v", err)
	}

	contents := []byte(`{"secret":"x"}`)
	digest := stateDigest(contents)
	if err := writeStateSnapshot(directory, digest, contents, original); err != nil {
		t.Fatal(err)
	}
	if _, err := readStateSnapshot(directory, digest, other); err == nil {
		t.Fatal("setup: the snapshot opened under another key")
	}
	if err := writeStateSnapshot(directory, digest, contents, other); err != nil {
		t.Fatalf("writing the same state over an unreadable snapshot = %v", err)
	}
	if read, err := readStateSnapshot(directory, digest, other); err != nil || !bytes.Equal(read, contents) {
		t.Fatalf("rewritten snapshot = %q, %v", read, err)
	}
}

// Gemini's third review: a replica that could not open its snapshot at
// startup still sent the manifest's digest, so the primary never sent the
// state again until it changed. It now sends none and takes the state back.
func TestReplicaFetchesAnUnreadableSnapshotAgain(t *testing.T) {
	_, _, replica, _ := fencingCluster(t)
	digest := replica.manifest.StateDigest
	if digest == "" {
		t.Fatal("setup: the cluster has no state")
	}
	path := stateSnapshotPath(replica.directory, digest)
	if err := os.WriteFile(path, []byte("sealed under another key"), 0o600); err != nil {
		t.Fatal(err)
	}
	replica.snapshotUnreadable = true
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := readStateSnapshot(replica.directory, digest, replica.sealer); err != nil {
		t.Fatalf("the snapshot is still unreadable: %v", err)
	}
	if replica.snapshotUnreadable {
		t.Fatal("the replica still counts its snapshot unreadable")
	}
}
