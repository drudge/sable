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
