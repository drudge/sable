package web

import (
	"crypto/mldsa"
	"encoding/json"
	"slices"
	"testing"
)

// Registration asks for ML-DSA ahead of the classical algorithms, so an
// authenticator that supports it makes a post-quantum passkey, and one that
// doesn't still picks ES256 or another algorithm it knows.
func TestPasskeyRegistrationOffersMLDSAFirst(t *testing.T) {
	harness := newPasskeyHarness(t)
	response := harness.call(harness.server.beginPasskeyRegistration, "/ui/profile/passkeys/begin?name=Test%20device", nil, true)
	if response.Code != 200 {
		t.Fatalf("options status %d: %s", response.Code, response.Body.String())
	}
	var value struct {
		PublicKey struct {
			PubKeyCredParams []struct{ Alg int }
		}
	}
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	algorithms := make([]int, 0, len(value.PublicKey.PubKeyCredParams))
	for _, parameter := range value.PublicKey.PubKeyCredParams {
		algorithms = append(algorithms, parameter.Alg)
	}
	if len(algorithms) < 4 || !slices.Equal(algorithms[:3], []int{-49, -48, -50}) {
		t.Fatalf("pubKeyCredParams = %v; want ML-DSA-65, -44, -87 first", algorithms)
	}
	for _, classical := range []int{-7, -8, -257} {
		if !slices.Contains(algorithms, classical) {
			t.Fatalf("pubKeyCredParams = %v; missing classical algorithm %d", algorithms, classical)
		}
	}
}

// An ML-DSA-65 passkey registers, is stored, and signs in.
func TestPasskeyMLDSARegistrationAndLogin(t *testing.T) {
	harness := newPasskeyHarness(t)
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	key := virtualPasskey{pq: pq, id: []byte("pq-credential-id")}
	challenge, handle := harness.options(harness.call(harness.server.beginPasskeyRegistration, "/ui/profile/passkeys/begin?name=PQ%20key", nil, true))
	key.handle = handle
	if response := harness.call(harness.server.finishPasskeyRegistration, "/ui/profile/passkeys/finish", key.response(t, challenge, testPasskeyOrigin, true, 0x45), true); response.Code != 200 {
		t.Fatalf("registration %d: %s", response.Code, response.Body.String())
	}

	challenge, _ = harness.options(harness.call(harness.server.beginPasskeyLogin, passkeyLoginBegin, nil, false))
	response := harness.call(harness.server.finishPasskeyLogin, passkeyLoginFinish, key.response(t, challenge, testPasskeyOrigin, false, 0x05), false)
	if response.Code != 200 {
		t.Fatalf("login %d: %s", response.Code, response.Body.String())
	}

	challenge, _ = harness.options(harness.call(harness.server.beginPasskeyLogin, passkeyLoginBegin, nil, false))
	assertion := key.response(t, challenge, testPasskeyOrigin, false, 0x05)
	var tampered map[string]any
	if err := json.Unmarshal(assertion, &tampered); err != nil {
		t.Fatal(err)
	}
	tampered["response"].(map[string]any)["signature"] = base64url(make([]byte, mldsa.MLDSA65SignatureSize))
	if response := harness.call(harness.server.finishPasskeyLogin, passkeyLoginFinish, jsonBytes(t, tampered), false); response.Code != 401 {
		t.Fatalf("forged ML-DSA assertion accepted: %d", response.Code)
	}
}
