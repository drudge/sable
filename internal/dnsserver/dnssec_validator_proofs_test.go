package dnsserver

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The proofs below replay records a parent zone really signs, demo. standing in
// for .com and secure.demo. for a signed domain under it. Each must leave the
// forged answer bogus.

// wideNSEC3 covers nearly every hash in zone, the way some record in a large
// parent's chain covers any name an attacker picks.
func wideNSEC3(t *testing.T, zone string, names ...string) *dns.NSEC3 {
	t.Helper()
	record := validatorNSEC3(strings.Repeat("0", 32), strings.Repeat("V", 32), zone, dns.TypeNS)
	for _, name := range names {
		if record.Match(name) || !record.Cover(name) {
			t.Skipf("the wide NSEC3 happens not to cover %s", name)
		}
	}
	return record
}

func signedDenial(t *testing.T, now time.Time, question string, qtype uint16, rcode int, signed ...signedRecord) *dns.Msg {
	t.Helper()
	response := new(dns.Msg)
	response.SetQuestion(question, qtype)
	response.SetRcode(response, rcode)
	for _, entry := range signed {
		response.Ns = append(response.Ns, entry.record, signValidatorRRSet(t, now, entry.zone, []dns.RR{entry.record}))
	}
	return response
}

type signedRecord struct {
	record dns.RR
	zone   validatorTestKey
}

func proofTestChain(t *testing.T, now time.Time) (*dnssecValidator, validatorTestKey, validatorTestKey, dnssecQuery) {
	t.Helper()
	root := newValidatorTestKey(t, ".")
	parent := newValidatorTestKey(t, "demo.")
	secure := newValidatorTestKey(t, "secure.demo.")
	queries := validatorChainQueries(t, now, root, parent, secure)
	queries[validatorQueryKey("unsigned.demo.", dns.TypeDS)] = validatorDSDenial(t, now, parent, "unsigned.demo.", dns.TypeNS)
	return validatorWithAnchor(t, root, now), parent, secure, mapValidatorQuery(queries)
}

func requireBogus(t *testing.T, validator *dnssecValidator, response *dns.Msg, query dnssecQuery) {
	t.Helper()
	state, err := validator.validate(context.Background(), response, response.Question[0], query)
	if err == nil || state != validationBogus {
		t.Fatalf("validate() = %v, %v; want bogus", state, err)
	}
}

// The parent's record at a delegation lists only NS and DS. It can deny DS
// there and nothing else, so it must not prove the child's apex has no A.
func TestDNSSECValidatorRejectsAParentDelegationAsNoData(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	validator, parent, _, query := proofTestChain(t, now)
	soa := validatorSOA("demo.")
	cut := validatorNSEC3(dns.HashName("secure.demo.", dns.SHA1, 0, ""), strings.Repeat("V", 32), "demo.", dns.TypeNS, dns.TypeDS, dns.TypeRRSIG)
	requireBogus(t, validator, signedDenial(t, now, "secure.demo.", dns.TypeA, dns.RcodeSuccess,
		signedRecord{soa, parent}, signedRecord{cut, parent}), query)

	nsecCut := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: "secure.demo.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "zzz.demo.", TypeBitMap: []uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC},
	}
	requireBogus(t, validator, signedDenial(t, now, "secure.demo.", dns.TypeA, dns.RcodeSuccess,
		signedRecord{soa, parent}, signedRecord{nsecCut, parent}), query)
}

// The same record can't be the closest encloser for a name inside the child,
// or any covering record in the parent's chain would deny every name there.
func TestDNSSECValidatorRejectsAParentDelegationAsClosestEncloser(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	validator, parent, _, query := proofTestChain(t, now)
	soa := validatorSOA("demo.")
	cut := validatorNSEC3(dns.HashName("secure.demo.", dns.SHA1, 0, ""), strings.Repeat("V", 32), "demo.", dns.TypeNS, dns.TypeDS, dns.TypeRRSIG)
	covering := wideNSEC3(t, "demo.", "www.secure.demo.", "*.secure.demo.")
	requireBogus(t, validator, signedDenial(t, now, "www.secure.demo.", dns.TypeA, dns.RcodeNameError,
		signedRecord{soa, parent}, signedRecord{cut, parent}, signedRecord{covering, parent}), query)
}

// A child's own closest encloser finished with the parent's covering records
// mixes two NSEC3 chains. Only the zone that holds the name may deny it.
func TestDNSSECValidatorRejectsAProofMixingTwoZones(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	validator, parent, secure, query := proofTestChain(t, now)
	soa := validatorSOA("secure.demo.")
	apex := validatorNSEC3(dns.HashName("secure.demo.", dns.SHA1, 0, ""), strings.Repeat("V", 32), "secure.demo.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY)
	apex.Flags = 0
	borrowed := wideNSEC3(t, "demo.", "www.secure.demo.", "*.secure.demo.")
	requireBogus(t, validator, signedDenial(t, now, "www.secure.demo.", dns.TypeA, dns.RcodeNameError,
		signedRecord{soa, secure}, signedRecord{apex, secure}, signedRecord{borrowed, parent}), query)

	// The same proof from the child's own chain is a real NXDOMAIN.
	own := wideNSEC3(t, "secure.demo.", "www.secure.demo.", "*.secure.demo.")
	own.Flags = 0
	honest := signedDenial(t, now, "www.secure.demo.", dns.TypeA, dns.RcodeNameError,
		signedRecord{soa, secure}, signedRecord{apex, secure}, signedRecord{own, secure})
	state, err := validator.validate(context.Background(), honest, honest.Question[0], query)
	if err != nil || state != validationSecure {
		t.Fatalf("honest validate() = %v, %v; want secure", state, err)
	}
}

// The parent's opt-out chain covers every hash, so with the child's delegation
// record as closest encloser it would prove any name below the child an
// unsigned delegation.
func TestDNSSECValidatorRejectsAnOptOutProofThroughAParentDelegation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	validator, parent, _, query := proofTestChain(t, now)
	soa := validatorSOA("demo.")
	cut := validatorNSEC3(dns.HashName("secure.demo.", dns.SHA1, 0, ""), strings.Repeat("V", 32), "demo.", dns.TypeNS, dns.TypeDS, dns.TypeRRSIG)
	optOut := wideNSEC3(t, "demo.", "sub.secure.demo.")
	forged := signedDenial(t, now, "sub.secure.demo.", dns.TypeDS, dns.RcodeSuccess,
		signedRecord{soa, parent}, signedRecord{cut, parent}, signedRecord{optOut, parent})
	queries := func(ctx context.Context, name string, recordType uint16) (*dns.Msg, error) {
		if normalizeFQDN(name) == "sub.secure.demo." && recordType == dns.TypeDS {
			return forged, nil
		}
		return query(ctx, name, recordType)
	}
	zone, err := validator.zoneKeys(context.Background(), "sub.secure.demo.", queries)
	if err == nil && zone.state == validationInsecure {
		t.Fatal("zoneKeys() took the parent's opt-out chain as proof that sub.secure.demo. is unsigned")
	}
}

// A signed wildcard answer replayed over a name that exists needs proof that
// the name doesn't, from the zone that signed the wildcard. A parent's NSEC
// at the delegation covers every name below it in canonical order and proves
// nothing about them.
func TestDNSSECValidatorRejectsAWildcardExpansionProvedByAnotherZone(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	validator, parent, secure, query := proofTestChain(t, now)
	answer, signature := wildcardAnswer(t, now, secure, validatorA("*.secure.demo.", "192.0.2.66"), "www.secure.demo.")
	cut := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: "secure.demo.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "zzz.demo.", TypeBitMap: []uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC},
	}
	forged := signedDenial(t, now, "www.secure.demo.", dns.TypeA, dns.RcodeSuccess, signedRecord{cut, parent})
	forged.Answer = []dns.RR{answer, signature}
	requireBogus(t, validator, forged, query)
}

// A signed wildcard CNAME into an unsigned zone makes the answer insecure, but
// only once the expansion is proved. Replayed over a name that exists, with no
// proof, it is bogus.
func TestDNSSECValidatorChecksAWildcardCNAMEIntoAnUnsignedZone(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	validator, _, secure, query := proofTestChain(t, now)
	alias := &dns.CNAME{
		Hdr:    dns.RR_Header{Name: "*.secure.demo.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
		Target: "target.unsigned.demo.",
	}
	expanded, signature := wildcardAnswer(t, now, secure, alias, "www.secure.demo.")
	target := validatorA("target.unsigned.demo.", "192.0.2.80")

	forged := new(dns.Msg)
	forged.SetQuestion("www.secure.demo.", dns.TypeA)
	forged.SetReply(forged)
	forged.Answer = []dns.RR{expanded, signature, target}
	requireBogus(t, validator, forged, query)

	proof := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: "secure.demo.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "zzz.secure.demo.", TypeBitMap: []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY},
	}
	honest := forged.Copy()
	honest.Ns = []dns.RR{proof, signValidatorRRSet(t, now, secure, []dns.RR{proof})}
	state, err := validator.validate(context.Background(), honest, honest.Question[0], query)
	if err != nil || state != validationInsecure {
		t.Fatalf("honest validate() = %v, %v; want insecure", state, err)
	}
}

func TestCoversNSECNameIgnoresADelegationAbove(t *testing.T) {
	t.Parallel()
	rootCut := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: "demo.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "zzz.", TypeBitMap: []uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC},
	}
	if !nsecCovers(rootCut, "*.secure.demo.") {
		t.Fatal("the root's delegation NSEC should cover names under it in canonical order")
	}
	if coversNSECName([]dns.RR{rootCut}, "*.secure.demo.") {
		t.Fatal("coversNSECName() let a delegation NSEC above the name cover it")
	}
}

// wildcardAnswer signs record at its wildcard owner and hands it back
// expanded to owner, the way an authoritative server answers from a wildcard.
func wildcardAnswer(t *testing.T, now time.Time, zone validatorTestKey, record dns.RR, owner string) (dns.RR, *dns.RRSIG) {
	t.Helper()
	signature := signValidatorRRSet(t, now, zone, []dns.RR{record})
	expanded := dns.Copy(record)
	expanded.Header().Name = owner
	signature.Hdr.Name = owner
	return expanded, signature
}

// Gemini's third review: an NSEC whose next name sits below the next closer
// name covers it in canonical order but shows it exists as an empty
// non-terminal. Taken as covering it, the apex NSEC as closest encloser
// denied every name under the empty non-terminal, here y.ent.secure.demo.,
// which sorts after leaf.ent.secure.demo. and may well exist.
func TestNSECProofsDoNotDenyNamesUnderAnEmptyNonTerminal(t *testing.T) {
	t.Parallel()
	nsec := func(owner, next string) *dns.NSEC {
		return &dns.NSEC{
			Hdr:        dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
			NextDomain: next, TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
		}
	}
	apex := nsec("secure.demo.", "a.secure.demo.")
	apex.TypeBitMap = []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY}
	records := []dns.RR{apex, nsec("a.secure.demo.", "leaf.ent.secure.demo.")}
	if provesNameError(records, "y.ent.secure.demo.", true) {
		t.Fatal("an NSEC over an empty non-terminal proved a name below it missing")
	}
	if provesWildcardExpansion(records, "y.ent.secure.demo.", "secure.demo.", true) {
		t.Fatal("an NSEC over an empty non-terminal proved a wildcard expansion below it")
	}
	if provesWildcardNoData(append(records, nsec("*.secure.demo.", "a.secure.demo.")), "y.ent.secure.demo.", dns.TypeAAAA, true) {
		t.Fatal("an NSEC over an empty non-terminal proved wildcard NODATA below it")
	}
}

// Gemini's third review: opt-out leaves unsigned delegations out of the
// NSEC3 chain, so an opt-out record covering the next closer name doesn't
// show the name is missing; .com's chain covers google.com that way. An
// NXDOMAIN resting on one is insecure (RFC 5155 section 9.2), not secure.
func TestDNSSECValidatorTreatsAnOptOutNameErrorAsInsecure(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	validator, parent, _, query := proofTestChain(t, now)
	soa := validatorSOA("demo.")
	apex := validatorNSEC3(dns.HashName("demo.", dns.SHA1, 0, ""), strings.Repeat("V", 32), "demo.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY)
	if apex.Flags&1 == 0 {
		t.Fatal("setup: validatorNSEC3 should make opt-out records")
	}
	covering := wideNSEC3(t, "demo.", "google.demo.", "*.demo.")
	if apex.Match("google.demo.") || covering.Match("demo.") {
		t.Skip("hashes collided")
	}
	forged := signedDenial(t, now, "google.demo.", dns.TypeA, dns.RcodeNameError,
		signedRecord{soa, parent}, signedRecord{apex, parent}, signedRecord{covering, parent})
	state, err := validator.validate(context.Background(), forged, forged.Question[0], query)
	if err != nil || state != validationInsecure {
		t.Fatalf("validate() = %v, %v; want insecure", state, err)
	}
	// Without opt-out the same chain proves the name missing.
	apex.Flags, covering.Flags = 0, 0
	honest := signedDenial(t, now, "google.demo.", dns.TypeA, dns.RcodeNameError,
		signedRecord{soa, parent}, signedRecord{apex, parent}, signedRecord{covering, parent})
	state, err = validator.validate(context.Background(), honest, honest.Question[0], query)
	if err != nil || state != validationSecure {
		t.Fatalf("honest validate() = %v, %v; want secure", state, err)
	}
}

// Gemini's third review: the validator kept a zone's state for up to the
// response's TTL even when its signatures ran out sooner. The response cache
// was already clamped to them.
func TestValidatorZoneStateExpiresWithItsSignatures(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	validator := &dnssecValidator{now: func() time.Time { return now }}
	response := new(dns.Msg)
	response.Ns = []dns.RR{
		validatorSOA("demo."),
		&dns.RRSIG{Hdr: dns.RR_Header{Name: "demo.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 3600},
			TypeCovered: dns.TypeSOA, Expiration: uint32(now.Add(90 * time.Second).Unix())},
	}
	response.Ns[0].Header().Ttl = 3600
	if got, want := validator.cacheExpiration(response), now.Add(90*time.Second); !got.Equal(want) {
		t.Fatalf("cacheExpiration() = %v; want %v", got, want)
	}
}

// A forged RRSIG naming an opt-out ancestor zone alongside a genuine wildcard
// RRSIG from a strictly signed child must not let the ancestor's opt-out NSEC3
// downgrade a missing child wildcard proof to insecure.
func TestDNSSECValidatorIgnoresForgedCrossZoneRRSIGInWildcardProof(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	validator, parent, child, query := proofTestChain(t, now)
	expanded, realSig := wildcardAnswer(t, now, child, validatorA("*.secure.demo.", "192.0.2.99"), "victim.secure.demo.")
	forgedParentSig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: "victim.secure.demo.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
		TypeCovered: dns.TypeA,
		Algorithm:   parent.key.Algorithm,
		Labels:      2,
		OrigTtl:     300,
		Expiration:  uint32(now.Add(24 * time.Hour).Unix()),
		Inception:   uint32(now.Add(-time.Hour).Unix()),
		KeyTag:      parent.key.KeyTag(),
		SignerName:  "demo.",
		Signature:   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	parentOptOut := wideNSEC3(t, "demo.", "victim.secure.demo.")
	response := signedDenial(t, now, "victim.secure.demo.", dns.TypeA, dns.RcodeSuccess, signedRecord{parentOptOut, parent})
	// Place the forged parent RRSIG first so the loop visits it before realSig.
	response.Answer = []dns.RR{expanded, forgedParentSig, realSig}
	requireBogus(t, validator, response, query)
}

// An opt-out wildcard CNAME into a strictly signed target zone must still
// validate the target's response proof rather than returning insecure early.
func TestDNSSECValidatorStillChecksResponseProofAfterOptOutWildcard(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	validator, parent, child, query := proofTestChain(t, now)
	alias := &dns.CNAME{
		Hdr:    dns.RR_Header{Name: "*.demo.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
		Target: "missing.secure.demo.",
	}
	expandedCNAME, cnameSig := wildcardAnswer(t, now, parent, alias, "wild.demo.")
	parentOptOut := wideNSEC3(t, "demo.", "wild.demo.")
	childSOA := validatorSOA("secure.demo.")
	// Carry the parent's opt-out wildcard proof and the child's SOA, but strip
	// the child's NSEC/NSEC3 proof for missing.secure.demo.
	response := signedDenial(t, now, "wild.demo.", dns.TypeA, dns.RcodeNameError,
		signedRecord{parentOptOut, parent}, signedRecord{childSOA, child})
	response.Answer = []dns.RR{expandedCNAME, cnameSig}
	requireBogus(t, validator, response, query)
}

// Asking .com for the DS of an unsigned name gets NODATA with the apex's NSEC3
// as closest encloser and an opt-out NSEC3 covering the next closer name. RFC
// 5155 section 8.6 accepts that for DS, and section 9.2 makes it insecure.
func TestDNSSECValidatorDSNoDataOptOut(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	validator, parent, _, query := proofTestChain(t, now)
	soa := validatorSOA("demo.")
	apex := validatorNSEC3(dns.HashName("demo.", dns.SHA1, 0, ""), strings.Repeat("V", 32), "demo.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY)
	apex.Flags = 0
	// .com sets the opt-out flag on its apex NSEC3 too.
	optOutApex := dns.Copy(apex).(*dns.NSEC3)
	optOutApex.Flags = 1
	optOut := wideNSEC3(t, "demo.", "unsigned.demo.")
	closed := dns.Copy(optOut).(*dns.NSEC3)
	closed.Flags = 0
	signedChild := validatorNSEC3(dns.HashName("secure.demo.", dns.SHA1, 0, ""), strings.Repeat("V", 32), "demo.", dns.TypeNS, dns.TypeDS, dns.TypeRRSIG)

	for _, test := range []struct {
		name     string
		question string
		qtype    uint16
		proof    []*dns.NSEC3
		insecure bool
	}{
		{"unsigned child", "unsigned.demo.", dns.TypeDS, []*dns.NSEC3{apex, optOut}, true},
		{"apex with the opt-out flag", "unsigned.demo.", dns.TypeDS, []*dns.NSEC3{optOutApex, optOut}, true},
		{"name below the unsigned child", "sub.unsigned.demo.", dns.TypeDS, []*dns.NSEC3{apex, optOut}, true},
		{"covering record without opt-out", "unsigned.demo.", dns.TypeDS, []*dns.NSEC3{apex, closed}, false},
		{"no closest encloser", "unsigned.demo.", dns.TypeDS, []*dns.NSEC3{optOut}, false},
		{"A instead of DS", "unsigned.demo.", dns.TypeA, []*dns.NSEC3{apex, optOut}, false},
		{"AAAA instead of DS", "unsigned.demo.", dns.TypeAAAA, []*dns.NSEC3{apex, optOut}, false},
		{"signed child's own record", "secure.demo.", dns.TypeDS, []*dns.NSEC3{apex, signedChild}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			signed := []signedRecord{{soa, parent}}
			for _, record := range test.proof {
				signed = append(signed, signedRecord{record, parent})
			}
			response := signedDenial(t, now, test.question, test.qtype, dns.RcodeSuccess, signed...)
			if !test.insecure {
				requireBogus(t, validator, response, query)
				return
			}
			state, err := validator.validate(context.Background(), response, response.Question[0], query)
			if err != nil || state != validationInsecure {
				t.Fatalf("validate() = %v, %v; want insecure", state, err)
			}
		})
	}
}
