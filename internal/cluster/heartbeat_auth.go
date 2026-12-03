package cluster

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	// statusSignatureHeader carries the HMAC under the shared status key,
	// which every release sends and checks.
	statusSignatureHeader = "X-Sable-Cluster-Signature"
	// nodeSignatureHeader and nodeKeyHeader carry the sender's Ed25519
	// signature and public key. A release that does not know them ignores
	// headers, so they need no protocol negotiation.
	nodeSignatureHeader = "X-Sable-Cluster-Node-Signature"
	nodeKeyHeader       = "X-Sable-Cluster-Node-Key"
	// nodePQSignatureHeader and nodePQKeyHeader carry the sender's ML-DSA-65
	// signature and public key beside the Ed25519 ones. Releases before
	// them ignore the headers the same way.
	nodePQSignatureHeader = "X-Sable-Cluster-Node-PQ-Signature"
	nodePQKeyHeader       = "X-Sable-Cluster-Node-PQ-Key"

	// maximumRetiredStatusKeys bounds the status keys a primary remembers
	// from earlier removals.
	maximumRetiredStatusKeys = 8
)

// nodeSignatureContext keeps a heartbeat signature from being valid for
// anything else signed with the same key.
const nodeSignatureContext = "sable cluster heartbeat v1\n"

// nodePQSignatureContext is the ML-DSA context string for the same purpose.
const nodePQSignatureContext = "sable cluster heartbeat v1"

// HeartbeatProof is what a heartbeat or probe carries to show who sent it.
type HeartbeatProof struct {
	// HMAC is the signature under the cluster's shared status key.
	HMAC string
	// NodeSignature and NodeKey are the sender's own Ed25519 signature and
	// public key, both base64.
	NodeSignature string
	NodeKey       string
	// PQSignature and PQKey are the sender's ML-DSA-65 signature and public
	// key, both base64. A member whose PQ key is recorded must carry both
	// signatures, so breaking either algorithm alone forges nothing.
	PQSignature string
	PQKey       string
}

// HeartbeatProofFrom reads a proof from a synchronization request's headers.
func HeartbeatProofFrom(header http.Header) HeartbeatProof {
	return HeartbeatProof{
		HMAC:          header.Get(statusSignatureHeader),
		NodeSignature: header.Get(nodeSignatureHeader),
		NodeKey:       header.Get(nodeKeyHeader),
		PQSignature:   header.Get(nodePQSignatureHeader),
		PQKey:         header.Get(nodePQKeyHeader),
	}
}

// replayKeyLocked is what the replay guard remembers for this heartbeat: the
// signature that authenticated it. For a member with a signing key that is
// its node signature, since the HMAC beside it is not checked; for any other
// sender it is the HMAC, so adding a stray node signature header cannot make
// a captured heartbeat look new.
func (service *Service) replayKeyLocked(heartbeat Heartbeat, proof HeartbeatProof) string {
	if entry, isMember := manifestMember(service.manifest, heartbeat.NodeID); isMember && entry.SigningKey != "" {
		return "node:" + strings.TrimSpace(proof.NodeSignature)
	}
	return proof.HMAC
}

// setHeartbeatProof signs a heartbeat request both ways.
func (service *Service) setHeartbeatProof(request *http.Request, statusKey string, heartbeat Heartbeat) {
	request.Header.Set(statusSignatureHeader, heartbeatSignature(statusKey, heartbeat))
	request.Header.Set(nodeSignatureHeader, nodeHeartbeatSignature(service.signingKey, heartbeat))
	request.Header.Set(nodeKeyHeader, service.signingPublic)
	request.Header.Set(nodePQSignatureHeader, nodePQHeartbeatSignature(service.pqSigningKey, heartbeat))
	request.Header.Set(nodePQKeyHeader, service.pqSigningPublic)
}

func nodePQHeartbeatSignature(key *mldsa.PrivateKey, heartbeat Heartbeat) string {
	contents, _ := json.Marshal(heartbeat)
	signature, err := key.Sign(nil, contents, &mldsa.Options{Context: nodePQSignatureContext})
	if err != nil {
		return ""
	}
	return base64.RawStdEncoding.EncodeToString(signature)
}

func validNodePQHeartbeatSignature(encodedKey string, heartbeat Heartbeat, signature string) bool {
	key, ok := decodePQSigningKey(encodedKey)
	if !ok {
		return false
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimSpace(signature))
	if err != nil || len(decoded) != mldsa.MLDSA65SignatureSize {
		return false
	}
	contents, _ := json.Marshal(heartbeat)
	return mldsa.Verify(key, contents, decoded, &mldsa.Options{Context: nodePQSignatureContext}) == nil
}

func nodeHeartbeatSignature(key ed25519.PrivateKey, heartbeat Heartbeat) string {
	contents, _ := json.Marshal(heartbeat)
	return base64.RawStdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(nodeSignatureContext), contents...)))
}

func validNodeHeartbeatSignature(encodedKey string, heartbeat Heartbeat, signature string) bool {
	key, ok := decodeSigningKey(encodedKey)
	if !ok {
		return false
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimSpace(signature))
	if err != nil || len(decoded) != ed25519.SignatureSize {
		return false
	}
	contents, _ := json.Marshal(heartbeat)
	return ed25519.Verify(key, append([]byte(nodeSignatureContext), contents...), decoded)
}

var (
	errHeartbeatSignature = errors.New("synchronization signature is invalid")
	// errRetiredStatusKey is a member without a signing key that still signs
	// with the status key a removal replaced. Nothing tells it from the
	// removed node, which knows that key too, so it has to join again.
	errRetiredStatusKey = errors.New("the cluster status key was replaced when a member was removed; join this node to the cluster again")
)

// authenticateHeartbeatLocked decides whether heartbeat comes from the member
// it names. A member with a signing key must sign with it; the status key no
// longer counts for that member, so a removed node that knows the status key
// cannot speak for it. A member without one (a release before signing keys)
// still proves itself with the current status key. A status key a removal
// replaced proves nothing: the removed node knows it, and anything that
// accepted it would answer with the new status key and the cluster's state.
// A node that is no longer a member and signs with one is told it was
// removed.
func (service *Service) authenticateHeartbeatLocked(heartbeat Heartbeat, proof HeartbeatProof) error {
	entry, isMember := manifestMember(service.manifest, heartbeat.NodeID)
	if isMember && entry.SigningKey != "" {
		if !validNodeHeartbeatSignature(entry.SigningKey, heartbeat, proof.NodeSignature) {
			return errHeartbeatSignature
		}
		if entry.PQSigningKey != "" && !validNodePQHeartbeatSignature(entry.PQSigningKey, heartbeat, proof.PQSignature) {
			return errHeartbeatSignature
		}
		return nil
	}
	if validHeartbeatSignature(service.manifest.StatusKey, heartbeat, proof.HMAC) {
		if !isMember {
			return ErrNodeRemoved
		}
		return nil
	}
	for _, retired := range service.manifest.RetiredStatusKeys {
		if !validHeartbeatSignature(retired.Key, heartbeat, proof.HMAC) {
			continue
		}
		if !isMember {
			return ErrNodeRemoved
		}
		return errRetiredStatusKey
	}
	return errHeartbeatSignature
}

// recordSigningKeyLocked lists a member's signing keys the first time an
// authenticated heartbeat offers them, so from then on only those keys speak
// for it. Only the primary changes the manifest.
//
// The Ed25519 key of a member without one is recorded from a heartbeat that
// also carries the current status key, which authenticateHeartbeatLocked
// already holds an unkeyed member to. The ML-DSA key of a member with an
// Ed25519 key but no ML-DSA key is recorded from a heartbeat that the
// Ed25519 key signed, so a member upgrades to signing with both without
// rejoining. Both can be recorded from the same heartbeat.
func (service *Service) recordSigningKeyLocked(heartbeat Heartbeat, proof HeartbeatProof, now time.Time) error {
	index := slices.IndexFunc(service.manifest.Nodes, func(node member) bool { return node.ID == heartbeat.NodeID })
	if index < 0 {
		return nil
	}
	entry := service.manifest.Nodes[index]
	signingKey := entry.SigningKey
	if signingKey == "" && proof.NodeKey != "" &&
		validHeartbeatSignature(service.manifest.StatusKey, heartbeat, proof.HMAC) &&
		validNodeHeartbeatSignature(proof.NodeKey, heartbeat, proof.NodeSignature) {
		signingKey = proof.NodeKey
	}
	pqSigningKey := entry.PQSigningKey
	if pqSigningKey == "" && signingKey != "" && proof.PQKey != "" &&
		validNodeHeartbeatSignature(signingKey, heartbeat, proof.NodeSignature) &&
		validNodePQHeartbeatSignature(proof.PQKey, heartbeat, proof.PQSignature) {
		pqSigningKey = proof.PQKey
	}
	if signingKey == entry.SigningKey && pqSigningKey == entry.PQSigningKey {
		return nil
	}
	candidate := cloneManifest(service.manifest)
	candidate.Generation++
	candidate.UpdatedAt = now
	candidate.Nodes[index].SigningKey = signingKey
	candidate.Nodes[index].PQSigningKey = pqSigningKey
	if err := writeManifest(service.directory, candidate); err != nil {
		return err
	}
	service.manifest = candidate
	return nil
}
