package dnsserver

import (
	"context"
	"crypto"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A zone whose DS set names only an algorithm the validator cannot verify,
// such as Ed448 today or a post-quantum algorithm tomorrow, is insecure, not
// bogus (RFC 4035 section 5.2). Before, its answers were SERVFAIL.
func TestDNSSECUnsupportedDSAlgorithmIsInsecure(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	root := newValidatorTestKey(t, ".")
	parent := newValidatorTestKey(t, "demo.")
	validator := validatorWithAnchor(t, root, now)

	ed448 := &dns.DNSKEY{
		Hdr:   dns.RR_Header{Name: "ed448.demo.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags: 257, Protocol: 3, Algorithm: dns.ED448,
		PublicKey: "3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA",
	}
	query := mapValidatorQuery(map[string]*dns.Msg{
		validatorQueryKey(".", dns.TypeDNSKEY):           validatorDNSKEYResponse(t, now, root),
		validatorQueryKey("demo.", dns.TypeDS):           validatorDSResponse(t, now, root, parent),
		validatorQueryKey("demo.", dns.TypeDNSKEY):       validatorDNSKEYResponse(t, now, parent),
		validatorQueryKey("ed448.demo.", dns.TypeDS):     signedDSResponse(t, now, parent, ed448.ToDS(dns.SHA256)),
		validatorQueryKey("ed448.demo.", dns.TypeDNSKEY): unsignedDNSKEYResponse(ed448),
	})
	answer := unverifiableAnswer("www.ed448.demo.", ed448, now)
	state, err := validator.validate(context.Background(), answer, answer.Question[0], query)
	if err != nil || state != validationInsecure {
		t.Fatalf("validate() = %v, %v; want insecure", state, err)
	}
}

// A DS digest type the validator cannot compute (GOST here) is ignored the
// same way, even when the key algorithm is one it knows.
func TestDNSSECUnsupportedDSDigestIsInsecure(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	root := newValidatorTestKey(t, ".")
	parent := newValidatorTestKey(t, "demo.")
	child := newValidatorTestKey(t, "gost.demo.")
	validator := validatorWithAnchor(t, root, now)

	ds := child.key.ToDS(dns.SHA256)
	ds.DigestType = dns.GOST94
	query := mapValidatorQuery(map[string]*dns.Msg{
		validatorQueryKey(".", dns.TypeDNSKEY):          validatorDNSKEYResponse(t, now, root),
		validatorQueryKey("demo.", dns.TypeDS):          validatorDSResponse(t, now, root, parent),
		validatorQueryKey("demo.", dns.TypeDNSKEY):      validatorDNSKEYResponse(t, now, parent),
		validatorQueryKey("gost.demo.", dns.TypeDS):     signedDSResponse(t, now, parent, ds),
		validatorQueryKey("gost.demo.", dns.TypeDNSKEY): validatorDNSKEYResponse(t, now, child),
	})
	answer := validatorSignedResponse(t, now, child, "www.gost.demo.", dns.TypeA, "192.0.2.30")
	state, err := validator.validate(context.Background(), answer, answer.Question[0], query)
	if err != nil || state != validationInsecure {
		t.Fatalf("validate() = %v, %v; want insecure", state, err)
	}
}

// RFC 9905 has validating resolvers treat RSASHA1 and RSASHA1-NSEC3-SHA1 as
// unsupported, so a correctly signed RSASHA1 zone is insecure.
func TestDNSSECRSASHA1ZoneIsInsecure(t *testing.T) {
	t.Parallel()
	for _, algorithm := range []uint8{dns.RSASHA1, dns.RSASHA1NSEC3SHA1} {
		t.Run(dns.AlgorithmToString[algorithm], func(t *testing.T) {
			t.Parallel()
			now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
			root := newValidatorTestKey(t, ".")
			parent := newValidatorTestKey(t, "demo.")
			child := newValidatorTestKeyWith(t, "legacy.demo.", algorithm, 2048)
			validator := validatorWithAnchor(t, root, now)

			query := mapValidatorQuery(map[string]*dns.Msg{
				validatorQueryKey(".", dns.TypeDNSKEY):            validatorDNSKEYResponse(t, now, root),
				validatorQueryKey("demo.", dns.TypeDS):            validatorDSResponse(t, now, root, parent),
				validatorQueryKey("demo.", dns.TypeDNSKEY):        validatorDNSKEYResponse(t, now, parent),
				validatorQueryKey("legacy.demo.", dns.TypeDS):     validatorDSResponse(t, now, parent, child),
				validatorQueryKey("legacy.demo.", dns.TypeDNSKEY): validatorDNSKEYResponse(t, now, child),
			})
			answer := validatorSignedResponse(t, now, child, "www.legacy.demo.", dns.TypeA, "192.0.2.40")
			state, err := validator.validate(context.Background(), answer, answer.Question[0], query)
			if err != nil || state != validationInsecure {
				t.Fatalf("validate() = %v, %v; want insecure", state, err)
			}
		})
	}
}

// In a zone with both a supported key and an RSASHA1 key, an answer signed
// only by the RSASHA1 key no longer counts: the zone is secure, so the answer
// is bogus. The same answer signed by the supported key is secure.
func TestDNSSECRSASHA1SignatureDoesNotSecureAMixedZone(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	root := newValidatorTestKey(t, ".")
	parent := newValidatorTestKey(t, "demo.")
	modern := newValidatorTestKey(t, "mixed.demo.")
	legacy := newValidatorTestKeyWith(t, "mixed.demo.", dns.RSASHA1, 2048)
	validator := validatorWithAnchor(t, root, now)

	keys := []dns.RR{modern.key, legacy.key}
	dnskeys := new(dns.Msg)
	dnskeys.SetQuestion("mixed.demo.", dns.TypeDNSKEY)
	dnskeys.SetReply(dnskeys)
	dnskeys.Answer = append(append([]dns.RR(nil), keys...), signValidatorRRSet(t, now, modern, keys), signValidatorRRSet(t, now, legacy, keys))
	query := mapValidatorQuery(map[string]*dns.Msg{
		validatorQueryKey(".", dns.TypeDNSKEY):           validatorDNSKEYResponse(t, now, root),
		validatorQueryKey("demo.", dns.TypeDS):           validatorDSResponse(t, now, root, parent),
		validatorQueryKey("demo.", dns.TypeDNSKEY):       validatorDNSKEYResponse(t, now, parent),
		validatorQueryKey("mixed.demo.", dns.TypeDS):     signedDSResponse(t, now, parent, modern.key.ToDS(dns.SHA256), legacy.key.ToDS(dns.SHA256)),
		validatorQueryKey("mixed.demo.", dns.TypeDNSKEY): dnskeys,
	})

	answer := validatorSignedResponse(t, now, legacy, "www.mixed.demo.", dns.TypeA, "192.0.2.50")
	if state, err := validator.validate(context.Background(), answer, answer.Question[0], query); err == nil || state != validationBogus {
		t.Fatalf("RSASHA1-only validate() = %v, %v; want bogus", state, err)
	}
	answer = validatorSignedResponse(t, now, modern, "www.mixed.demo.", dns.TypeA, "192.0.2.50")
	if state, err := validator.validate(context.Background(), answer, answer.Question[0], query); err != nil || state != validationSecure {
		t.Fatalf("ECDSA validate() = %v, %v; want secure", state, err)
	}
}

// A configured trust anchor that names only RSASHA1 makes its zone insecure.
func TestDNSSECRSASHA1TrustAnchorIsInsecure(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	anchor := newValidatorTestKeyWith(t, "private.", dns.RSASHA1, 2048)
	validator := validatorWithAnchor(t, anchor, now)
	query := mapValidatorQuery(map[string]*dns.Msg{
		validatorQueryKey("private.", dns.TypeDNSKEY): validatorDNSKEYResponse(t, now, anchor),
	})
	answer := validatorSignedResponse(t, now, anchor, "www.private.", dns.TypeA, "192.0.2.60")
	state, err := validator.validate(context.Background(), answer, answer.Question[0], query)
	if err != nil || state != validationInsecure {
		t.Fatalf("validate() = %v, %v; want insecure", state, err)
	}
}

func newValidatorTestKeyWith(t *testing.T, owner string, algorithm uint8, bits int) validatorTestKey {
	t.Helper()
	key := &dns.DNSKEY{
		Hdr:   dns.RR_Header{Name: dns.Fqdn(owner), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags: 257, Protocol: 3, Algorithm: algorithm,
	}
	private, err := key.Generate(bits)
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := private.(crypto.Signer)
	if !ok {
		t.Fatalf("private key %T is not crypto.Signer", private)
	}
	return validatorTestKey{key: key, private: signer}
}

func signedDSResponse(t *testing.T, now time.Time, parent validatorTestKey, records ...*dns.DS) *dns.Msg {
	t.Helper()
	rrset := make([]dns.RR, 0, len(records))
	for _, record := range records {
		record.Hdr.Ttl = 300
		rrset = append(rrset, record)
	}
	response := new(dns.Msg)
	response.SetQuestion(records[0].Hdr.Name, dns.TypeDS)
	response.SetReply(response)
	response.Answer = append(rrset, signValidatorRRSet(t, now, parent, rrset))
	return response
}

func unsignedDNSKEYResponse(key *dns.DNSKEY) *dns.Msg {
	response := new(dns.Msg)
	response.SetQuestion(key.Hdr.Name, dns.TypeDNSKEY)
	response.SetReply(response)
	response.Answer = []dns.RR{key}
	return response
}

// unverifiableAnswer is an A record with an RRSIG this validator cannot check:
// the signature bytes are filler under an algorithm it does not verify.
func unverifiableAnswer(owner string, key *dns.DNSKEY, now time.Time) *dns.Msg {
	record := validatorA(owner, "192.0.2.20")
	response := new(dns.Msg)
	response.SetQuestion(owner, dns.TypeA)
	response.SetReply(response)
	response.Answer = []dns.RR{record, &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: owner, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
		TypeCovered: dns.TypeA, Algorithm: key.Algorithm, Labels: uint8(dns.CountLabel(owner)), OrigTtl: 300,
		Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix()),
		KeyTag: key.KeyTag(), SignerName: key.Hdr.Name, Signature: "AAAA",
	}}
	return response
}
