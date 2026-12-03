package cluster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

// Sealer encrypts what this node keeps on disk with a key held outside the
// cluster directory (the application's secret vault). label binds a
// ciphertext to its purpose, so one file cannot be swapped for another.
type Sealer interface {
	Seal(label string, plaintext []byte) ([]byte, error)
	Open(label string, sealed []byte) ([]byte, error)
}

// sealedMagic starts every sealed file. A file without it predates sealing
// and is read as plaintext once, then rewritten sealed.
var sealedMagic = []byte("SABLESEAL1\n")

// sealFile returns what to write for plaintext: sealed when a sealer is
// configured, unchanged otherwise (only tests run without one).
func sealFile(sealer Sealer, label string, plaintext []byte) ([]byte, error) {
	if sealer == nil {
		return plaintext, nil
	}
	sealed, err := sealer.Seal(label, plaintext)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(nil), sealedMagic...), sealed...), nil
}

// openFile reverses sealFile. legacy reports a plaintext file written before
// sealing, which the caller should rewrite.
func openFile(sealer Sealer, label string, contents []byte) (plaintext []byte, legacy bool, err error) {
	if !bytes.HasPrefix(contents, sealedMagic) {
		return contents, sealer != nil, nil
	}
	if sealer == nil {
		return nil, false, errors.New("file is sealed and no sealer is configured")
	}
	plaintext, err = sealer.Open(label, contents[len(sealedMagic):])
	return plaintext, false, err
}

const signingKeyFileName = "node-signing.key"

// loadOrCreateSigningKey returns this node's Ed25519 heartbeat key, making
// one on first start. The private key never leaves the node: members verify
// its heartbeats with the public half listed in the manifest, so a node that
// is removed cannot sign as anyone else.
//
// A key this node cannot open, typically one a restore brought back from a
// host with another vault key, is set aside and replaced. The node starts,
// but its cluster no longer recognizes it, so it has to rejoin; refusing to
// start left it with no console to do that from.
func loadOrCreateSigningKey(directory string, sealer Sealer, logger *slog.Logger) (ed25519.PrivateKey, error) {
	path := filepath.Join(directory, signingKeyFileName)
	contents, err := os.ReadFile(path)
	switch {
	case err == nil:
		seed, legacy, openErr := openFile(sealer, signingKeyFileName, contents)
		if openErr == nil && len(seed) != ed25519.SeedSize {
			openErr = errors.New("cluster signing key is invalid")
		}
		if openErr != nil {
			aside := path + ".unreadable"
			if err := os.Rename(path, aside); err != nil {
				return nil, fmt.Errorf("set aside unreadable cluster signing key: %w", err)
			}
			if logger != nil {
				logger.Warn("cluster signing key cannot be opened; made a new one, so this node has to rejoin its cluster",
					"error", openErr, "set_aside", aside)
			}
			return createSigningKey(path, sealer)
		}
		if legacy {
			if err := writeSigningKey(path, sealer, seed); err != nil {
				return nil, err
			}
		}
		return ed25519.NewKeyFromSeed(seed), nil
	case errors.Is(err, os.ErrNotExist):
		return createSigningKey(path, sealer)
	default:
		return nil, fmt.Errorf("read cluster signing key: %w", err)
	}
}

func createSigningKey(path string, sealer Sealer) (ed25519.PrivateKey, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generate cluster signing key: %w", err)
	}
	if err := writeSigningKey(path, sealer, seed); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func writeSigningKey(path string, sealer Sealer, seed []byte) error {
	contents, err := sealFile(sealer, signingKeyFileName, seed)
	if err != nil {
		return fmt.Errorf("seal cluster signing key: %w", err)
	}
	return writeFileAtomic(path, contents)
}

// writeFileAtomic replaces path with contents, readable only by this user.
func writeFileAtomic(path string, contents []byte) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, "."+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("create temporary %s: %w", filepath.Base(path), err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return fmt.Errorf("secure temporary %s: %w", filepath.Base(path), err)
	}
	if _, err := temporary.Write(contents); err != nil {
		temporary.Close()
		return fmt.Errorf("write temporary %s: %w", filepath.Base(path), err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("sync temporary %s: %w", filepath.Base(path), err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary %s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", filepath.Base(path), err)
	}
	return syncDirectory(directory)
}

func encodeSigningKey(key ed25519.PublicKey) string {
	return base64.RawStdEncoding.EncodeToString(key)
}

func decodeSigningKey(value string) (ed25519.PublicKey, bool) {
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(decoded), true
}

// pqSigningKeyInfo separates the ML-DSA seed derived from the signing key
// file from any other use of that seed.
const pqSigningKeyInfo = "sable cluster ML-DSA-65 signing key v1"

// derivePQSigningKey derives this node's ML-DSA-65 key from its Ed25519 seed,
// so the one sealed key file holds both and nothing new is stored. A node
// that makes a new signing key gets a new ML-DSA key with it.
func derivePQSigningKey(key ed25519.PrivateKey) (*mldsa.PrivateKey, error) {
	seed, err := hkdf.Key(sha256.New, key.Seed(), nil, pqSigningKeyInfo, mldsa.PrivateKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive cluster ML-DSA signing key: %w", err)
	}
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, fmt.Errorf("derive cluster ML-DSA signing key: %w", err)
	}
	return private, nil
}

func encodePQSigningKey(key *mldsa.PublicKey) string {
	return base64.RawStdEncoding.EncodeToString(key.Bytes())
}

func decodePQSigningKey(value string) (*mldsa.PublicKey, bool) {
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != mldsa.MLDSA65PublicKeySize {
		return nil, false
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), decoded)
	if err != nil {
		return nil, false
	}
	return key, true
}
