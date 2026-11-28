package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A zone's last NSEC wraps around to its apex, so in canonical order it covers
// every name outside the zone. attacker.demo.'s, validly signed by its own key,
// must not deny a name in secure.demo..
func TestDNSSECValidatorRejectsAWrappingNSECFromAnotherZone(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	root := newValidatorTestKey(t, ".")
	parent := newValidatorTestKey(t, "demo.")
	secure := newValidatorTestKey(t, "secure.demo.")
	attacker := newValidatorTestKey(t, "attacker.demo.")
	validator := validatorWithAnchor(t, root, now)
	queries := validatorChainQueries(t, now, root, parent, secure)
	queries[validatorQueryKey("attacker.demo.", dns.TypeDS)] = validatorDSResponse(t, now, parent, attacker)
	queries[validatorQueryKey("attacker.demo.", dns.TypeDNSKEY)] = validatorDNSKEYResponse(t, now, attacker)
	query := mapValidatorQuery(queries)

	wrapping := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: "z.attacker.demo.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "attacker.demo.", TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
	}
	forged := new(dns.Msg)
	forged.SetQuestion("www.secure.demo.", dns.TypeA)
	forged.SetRcode(forged, dns.RcodeNameError)
	forged.Ns = []dns.RR{wrapping, signValidatorRRSet(t, now, attacker, []dns.RR{wrapping})}

	state, err := validator.validate(context.Background(), forged, forged.Question[0], query)
	if err == nil || state != validationBogus {
		t.Fatalf("validate() = %v, %v; want bogus", state, err)
	}
}

// An unsigned SOA from some other, really unsigned, zone says nothing about
// secure.demo.. An NXDOMAIN carrying only that must stay bogus rather than
// pass as insecure.
func TestDNSSECValidatorRejectsAnUnsignedSOAInPlaceOfADenial(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	parent := newValidatorTestKey(t, "demo.")
	secure := newValidatorTestKey(t, "secure.demo.")
	validator := validatorWithAnchor(t, parent, now)
	query := mapValidatorQuery(map[string]*dns.Msg{
		validatorQueryKey("demo.", dns.TypeDNSKEY):         validatorDNSKEYResponse(t, now, parent),
		validatorQueryKey("unsigned.demo.", dns.TypeDS):    validatorDSDenial(t, now, parent, "unsigned.demo.", dns.TypeNS),
		validatorQueryKey("secure.demo.", dns.TypeDS):      validatorDSResponse(t, now, parent, secure),
		validatorQueryKey("secure.demo.", dns.TypeDNSKEY):  validatorDNSKEYResponse(t, now, secure),
		validatorQueryKey("www.secure.demo.", dns.TypeDS):  validatorDSDenial(t, now, secure, "www.secure.demo.", dns.TypeA),
		validatorQueryKey("www.secure.demo.", dns.TypeSOA): validatorDSDenial(t, now, secure, "www.secure.demo.", dns.TypeA),
	})
	forged := new(dns.Msg)
	forged.SetQuestion("www.secure.demo.", dns.TypeA)
	forged.SetRcode(forged, dns.RcodeNameError)
	forged.Ns = []dns.RR{validatorSOA("unsigned.demo.")}

	state, err := validator.validate(context.Background(), forged, forged.Question[0], query)
	if err == nil || state != validationBogus {
		t.Fatalf("validate() = %v, %v; want bogus", state, err)
	}

	// The same SOA beside a name that really is in the unsigned zone still
	// makes an insecure NXDOMAIN.
	honest := new(dns.Msg)
	honest.SetQuestion("missing.unsigned.demo.", dns.TypeA)
	honest.SetRcode(honest, dns.RcodeNameError)
	honest.Ns = []dns.RR{validatorSOA("unsigned.demo.")}
	state, err = validator.validate(context.Background(), honest, honest.Question[0], query)
	if err != nil || state != validationInsecure {
		t.Fatalf("honest validate() = %v, %v; want insecure", state, err)
	}
}

// .com signs its delegations' NSEC3 records with the opt-out flag. Replaying the
// one that matches a signed child, with the DS answer stripped, must not prove
// the child unsigned: it matches the name rather than covering it, and there
// is no closest-encloser proof.
func TestDNSSECValidatorRejectsAReplayedOptOutNSEC3(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	parent := newValidatorTestKey(t, "demo.")
	validator := validatorWithAnchor(t, parent, now)
	childHash := dns.HashName("secure.demo.", dns.SHA1, 0, "")
	replayed := validatorNSEC3(childHash, strings.Repeat("V", 32), "demo.", dns.TypeNS, dns.TypeDS, dns.TypeRRSIG)
	soa := validatorSOA("demo.")
	stripped := new(dns.Msg)
	stripped.SetQuestion("secure.demo.", dns.TypeDS)
	stripped.SetReply(stripped)
	stripped.Ns = []dns.RR{
		soa, signValidatorRRSet(t, now, parent, []dns.RR{soa}),
		replayed, signValidatorRRSet(t, now, parent, []dns.RR{replayed}),
	}
	query := mapValidatorQuery(map[string]*dns.Msg{
		validatorQueryKey("demo.", dns.TypeDNSKEY):    validatorDNSKEYResponse(t, now, parent),
		validatorQueryKey("secure.demo.", dns.TypeDS): stripped,
	})
	zone, err := validator.zoneKeys(context.Background(), "secure.demo.", query)
	if err == nil && zone.state == validationInsecure {
		t.Fatal("zoneKeys() took a replayed opt-out NSEC3 as proof of an unsigned delegation")
	}
}

// A real opt-out denial, the apex's NSEC3 as closest encloser and an opt-out
// NSEC3 covering the child, still proves the delegation unsigned.
func TestDNSSECValidatorAcceptsAnOptOutDelegationWithItsClosestEncloser(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	parent := newValidatorTestKey(t, "demo.")
	validator := validatorWithAnchor(t, parent, now)
	apexHash := dns.HashName("demo.", dns.SHA1, 0, "")
	apex := validatorNSEC3(apexHash, strings.Repeat("V", 32), "demo.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY)
	apex.Flags = 0
	covering := validatorNSEC3(strings.Repeat("0", 32), strings.Repeat("V", 32), "demo.", dns.TypeNS)
	if covering.Match("unsigned.demo.") || !covering.Cover("unsigned.demo.") {
		t.Skip("the covering NSEC3 happens to match the child's hash")
	}
	soa := validatorSOA("demo.")
	denial := new(dns.Msg)
	denial.SetQuestion("unsigned.demo.", dns.TypeDS)
	denial.SetReply(denial)
	denial.Ns = []dns.RR{
		soa, signValidatorRRSet(t, now, parent, []dns.RR{soa}),
		apex, signValidatorRRSet(t, now, parent, []dns.RR{apex}),
		covering, signValidatorRRSet(t, now, parent, []dns.RR{covering}),
	}
	query := mapValidatorQuery(map[string]*dns.Msg{
		validatorQueryKey("demo.", dns.TypeDNSKEY):      validatorDNSKEYResponse(t, now, parent),
		validatorQueryKey("unsigned.demo.", dns.TypeDS): denial,
	})
	zone, err := validator.zoneKeys(context.Background(), "unsigned.demo.", query)
	if err != nil || zone.state != validationInsecure {
		t.Fatalf("zoneKeys() = %v, %v; want insecure", zone.state, err)
	}
}

// KeyTrap: many signatures that share the key's tag must not each be checked.
func TestDNSSECValidatorCapsSignatureChecks(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	zone := newValidatorTestKey(t, "secure.demo.")
	validator := validatorWithAnchor(t, zone, now)
	query := mapValidatorQuery(map[string]*dns.Msg{
		validatorQueryKey("secure.demo.", dns.TypeDNSKEY): validatorDNSKEYResponse(t, now, zone),
	})
	record := validatorA("www.secure.demo.", "192.0.2.10")
	response := new(dns.Msg)
	response.SetQuestion("www.secure.demo.", dns.TypeA)
	response.SetReply(response)
	response.Answer = []dns.RR{record}
	for range 4 * maximumRRSetSignatureChecks {
		signature := signValidatorRRSet(t, now, zone, []dns.RR{record})
		signature.Signature = "AAAA" + signature.Signature[4:]
		response.Answer = append(response.Answer, signature)
	}
	state, err := validator.validate(context.Background(), response, response.Question[0], query)
	if state != validationBogus || !errors.Is(err, errSignatureBudget) {
		t.Fatalf("validate() = %v, %v; want bogus from the signature budget", state, err)
	}
}

func TestSignatureBudgetIsSharedAcrossOneValidation(t *testing.T) {
	t.Parallel()
	ctx := withSignatureBudget(context.Background())
	if withSignatureBudget(ctx) != ctx {
		t.Fatal("a nested validation started a fresh budget")
	}
	for range maximumSignatureChecks {
		if !spendSignatureCheck(ctx) {
			t.Fatal("budget ran out early")
		}
	}
	if spendSignatureCheck(ctx) {
		t.Fatal("budget allowed one check too many")
	}
}

func TestBoundedNSEC3DropsCostlyRecords(t *testing.T) {
	t.Parallel()
	cheap := validatorNSEC3(strings.Repeat("0", 32), strings.Repeat("V", 32), "demo.", dns.TypeA)
	costly := validatorNSEC3(strings.Repeat("1", 32), strings.Repeat("V", 32), "demo.", dns.TypeA)
	costly.Iterations = maximumNSEC3Iterations + 1
	soa := validatorSOA("demo.")
	kept := boundedNSEC3([]dns.RR{soa, cheap, costly})
	if len(kept) != 2 || kept[0] != soa || kept[1] != cheap {
		t.Fatalf("boundedNSEC3() = %v; want the SOA and the cheap NSEC3", kept)
	}
	flood := []dns.RR{soa}
	for range maximumDenialNSEC3 + 1 {
		flood = append(flood, cheap)
	}
	if kept := boundedNSEC3(flood); len(kept) != 1 || kept[0] != soa {
		t.Fatalf("boundedNSEC3() on a flood kept %d records; want only the SOA", len(kept))
	}
}

func TestValidatedZoneCacheStaysBoundedAndFindsAncestors(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	validator, err := newDNSSECValidator(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	validator.now = func() time.Time { return now }
	for index := range maximumValidatedZones + 100 {
		validator.cacheZone(fmt.Sprintf("zone%d.demo.", index), validatedZone{state: validationSecure, expiresAt: now.Add(time.Hour)})
	}
	if size := len(validator.zones); size > maximumValidatedZones {
		t.Fatalf("cache holds %d zones; want at most %d", size, maximumValidatedZones)
	}
	validator.cacheZone("unsigned.demo.", validatedZone{state: validationInsecure, expiresAt: now.Add(time.Hour)})
	if !validator.cachedInsecureAncestor("a.b.unsigned.demo.") {
		t.Fatal("an insecure ancestor was not found")
	}
	if validator.cachedInsecureAncestor("unsigned.example.") {
		t.Fatal("an unrelated name found an insecure ancestor")
	}
}

func TestDNSKeysSkipRevokedKeysAndDSPrefersStrongDigests(t *testing.T) {
	t.Parallel()
	active := newValidatorTestKey(t, "demo.").key
	revoked := newValidatorTestKey(t, "demo.").key
	revoked.Flags |= dns.REVOKE
	if keys := dnsKeys([]dns.RR{active, revoked}); len(keys) != 1 || keys[0] != active {
		t.Fatalf("dnsKeys() = %v; want only the active key", keys)
	}
	sha1, sha256 := active.ToDS(dns.SHA1), active.ToDS(dns.SHA256)
	if records := preferredDS([]*dns.DS{sha1, sha256}); len(records) != 1 || records[0] != sha256 {
		t.Fatalf("preferredDS() = %v; want only the SHA-256 record", records)
	}
	if records := preferredDS([]*dns.DS{sha1}); len(records) != 1 {
		t.Fatalf("preferredDS() dropped a lone SHA-1 record")
	}
}

func validatorNSEC3(ownerHash, nextHash, zone string, types ...uint16) *dns.NSEC3 {
	return &dns.NSEC3{
		Hdr:  dns.RR_Header{Name: strings.ToLower(ownerHash) + "." + zone, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
		Hash: dns.SHA1, Flags: 1, Iterations: 0, SaltLength: 0, Salt: "",
		HashLength: 20, NextDomain: nextHash, TypeBitMap: types,
	}
}
