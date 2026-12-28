package dnsserver

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"math/big"
	"slices"

	"github.com/miekg/dns"
)

const (
	// maximumStandardRSAExponent is the largest public exponent crypto/rsa
	// and miekg/dns accept.
	maximumStandardRSAExponent = 1<<31 - 1
	// maximumRSAExponentBits caps the public exponent (FIPS 186-5 appendix
	// A.1.1 has e below 2^256). RFC 3110 allows one as long as the modulus, but
	// checking a signature then costs about 100 times a normal one, which a
	// hostile zone could use to burn CPU.
	maximumRSAExponentBits = 256
	// The modulus bounds match the ones miekg/dns and crypto/rsa apply to a
	// key with an ordinary exponent.
	minimumRSAModulusBits  = 1024
	maximumRSAModulusBytes = 512
)

// The DER DigestInfo prefixes from RFC 8017 section 9.2, note 1.
var (
	sha256DigestInfo = []byte{0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20}
	sha512DigestInfo = []byte{0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40}
)

// verifyRRSIG checks signature over rrset with key. miekg/dns refuses an RSA
// key whose exponent does not fit in 31 bits, although RFC 3110 section 2
// allows one and lv. signs with 2^32+1, so those keys are checked here.
func verifyRRSIG(signature *dns.RRSIG, key *dns.DNSKEY, rrset []dns.RR) error {
	err := signature.Verify(key, rrset)
	if errors.Is(err, dns.ErrKey) && (key.Algorithm == dns.RSASHA256 || key.Algorithm == dns.RSASHA512) {
		return verifyRRSIGLargeExponent(signature, key, rrset)
	}
	return err
}

// verifyRRSIGLargeExponent is RRSIG.Verify for RSASHA256 and RSASHA512 keys
// (RFC 5702) with an exponent above maximumStandardRSAExponent. Any other key
// is dns.ErrKey.
func verifyRRSIGLargeExponent(signature *dns.RRSIG, key *dns.DNSKEY, rrset []dns.RR) error {
	if err := checkRRSIGApplies(signature, key, rrset); err != nil {
		return err
	}
	exponent, modulus, err := largeExponentRSAKey(key)
	if err != nil {
		return err
	}
	signed, err := rrsigSignedData(signature, rrset)
	if err != nil {
		return err
	}
	var digestInfo []byte
	switch key.Algorithm {
	case dns.RSASHA256:
		digest := sha256.Sum256(signed)
		digestInfo = slices.Concat(sha256DigestInfo, digest[:])
	case dns.RSASHA512:
		digest := sha512.Sum512(signed)
		digestInfo = slices.Concat(sha512DigestInfo, digest[:])
	default:
		return dns.ErrAlg
	}
	contents, err := base64.StdEncoding.DecodeString(signature.Signature)
	if err != nil {
		return rsa.ErrVerification
	}
	return verifyPKCS1v15(exponent, modulus, digestInfo, contents)
}

// checkRRSIGApplies repeats the checks RRSIG.Verify makes before the
// cryptographic one (RFC 4035 section 5.3.1), with the same errors.
func checkRRSIGApplies(signature *dns.RRSIG, key *dns.DNSKEY, rrset []dns.RR) error {
	if !dns.IsRRset(rrset) {
		return dns.ErrRRset
	}
	signer := dns.CanonicalName(signature.SignerName)
	if signature.KeyTag != key.KeyTag() ||
		signature.Hdr.Class != key.Hdr.Class ||
		signature.Algorithm != key.Algorithm ||
		signer != dns.CanonicalName(key.Hdr.Name) ||
		key.Protocol != 3 ||
		key.Flags&dns.ZONE == 0 {
		return dns.ErrKey
	}
	header := rrset[0].Header()
	if header.Class != signature.Hdr.Class ||
		header.Rrtype != signature.TypeCovered ||
		dns.CountLabel(header.Name) < int(signature.Labels) ||
		dns.CanonicalName(header.Name) != dns.CanonicalName(signature.Hdr.Name) ||
		!dns.IsSubDomain(signer, header.Name) {
		return dns.ErrRRset
	}
	return nil
}

// largeExponentRSAKey reads an RFC 3110 section 2 public key: the exponent
// length in one byte, or in two after a zero byte, then the exponent and the
// modulus, neither with leading zeros.
func largeExponentRSAKey(key *dns.DNSKEY) (exponent, modulus *big.Int, err error) {
	contents, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil || len(contents) < 3 {
		return nil, nil, dns.ErrKey
	}
	length, contents := int(contents[0]), contents[1:]
	if length == 0 {
		length, contents = int(contents[0])<<8|int(contents[1]), contents[2:]
	}
	if length == 0 || length >= len(contents) {
		return nil, nil, dns.ErrKey
	}
	exponentBytes, modulusBytes := contents[:length], contents[length:]
	if exponentBytes[0] == 0 || modulusBytes[0] == 0 || len(modulusBytes) > maximumRSAModulusBytes {
		return nil, nil, dns.ErrKey
	}
	exponent = new(big.Int).SetBytes(exponentBytes)
	modulus = new(big.Int).SetBytes(modulusBytes)
	if exponent.Cmp(big.NewInt(maximumStandardRSAExponent)) <= 0 ||
		exponent.BitLen() > maximumRSAExponentBits ||
		exponent.Bit(0) == 0 ||
		modulus.BitLen() < minimumRSAModulusBits ||
		modulus.Bit(0) == 0 {
		return nil, nil, dns.ErrKey
	}
	return exponent, modulus, nil
}

// verifyPKCS1v15 is RSASSA-PKCS1-v1_5 verification (RFC 8017 section 8.2.2).
// It builds the one encoding the digest may have and compares all of it,
// rather than parsing what the signature decrypts to, so there is no lenient
// padding to forge against.
func verifyPKCS1v15(exponent, modulus *big.Int, digestInfo, signature []byte) error {
	size := (modulus.BitLen() + 7) / 8
	representative := new(big.Int).SetBytes(signature)
	if len(signature) != size || representative.Cmp(modulus) >= 0 {
		return rsa.ErrVerification
	}
	// The smallest modulus leaves more than the 8 padding bytes the RFC
	// requires, even with a SHA-512 digest.
	expected := slices.Concat(
		[]byte{0x00, 0x01},
		bytes.Repeat([]byte{0xff}, size-len(digestInfo)-3),
		[]byte{0x00},
		digestInfo,
	)
	encoded := representative.Exp(representative, exponent, modulus).FillBytes(make([]byte, size))
	if subtle.ConstantTimeCompare(encoded, expected) != 1 {
		return rsa.ErrVerification
	}
	return nil
}

// rrsigSignedData rebuilds the bytes an RRSIG signs (RFC 4034 section
// 3.1.8.1): its own RDATA without the signature, then the RRset in canonical
// form and order with duplicates removed (sections 6.2 and 6.3).
func rrsigSignedData(signature *dns.RRSIG, rrset []dns.RR) ([]byte, error) {
	unsigned := *signature
	unsigned.SignerName = dns.CanonicalName(signature.SignerName)
	unsigned.Signature = ""
	wire, rdata, err := packRecord(&unsigned)
	if err != nil {
		return nil, err
	}
	signed := wire[rdata:]

	type canonicalRecord struct {
		wire  []byte
		rdata int
	}
	records := make([]canonicalRecord, 0, len(rrset))
	for _, record := range rrset {
		wire, rdata, err := packRecord(canonicalRR(record, signature))
		if err != nil {
			return nil, err
		}
		records = append(records, canonicalRecord{wire, rdata})
	}
	slices.SortFunc(records, func(a, b canonicalRecord) int {
		return bytes.Compare(a.wire[a.rdata:], b.wire[b.rdata:])
	})
	records = slices.CompactFunc(records, func(a, b canonicalRecord) bool {
		return bytes.Equal(a.wire, b.wire)
	})
	for _, record := range records {
		signed = append(signed, record.wire...)
	}
	return signed, nil
}

// packRecord packs record without name compression and reports where its
// RDATA starts.
func packRecord(record dns.RR) (wire []byte, rdata int, err error) {
	wire = make([]byte, dns.Len(record)+1)
	length, err := dns.PackRR(record, wire, 0, nil, false)
	if err != nil {
		return nil, 0, err
	}
	_, owner, err := dns.UnpackDomainName(wire, 0)
	if err != nil {
		return nil, 0, err
	}
	// The type, class, TTL, and RDATA length follow the owner name.
	return wire[:length], owner + 10, nil
}

// canonicalRR copies record into the form its signature covers (RFC 4034
// section 6.2): the original TTL, lowercase names, and the wildcard owner when
// the answer was expanded from one (RFC 4035 section 5.3.2).
func canonicalRR(record dns.RR, signature *dns.RRSIG) dns.RR {
	record = dns.Copy(record)
	header := record.Header()
	header.Ttl = signature.OrigTtl
	if labels := int(signature.Labels); dns.CountLabel(header.Name) > labels {
		suffix, _ := dns.PrevLabel(header.Name, labels)
		header.Name = "*." + header.Name[suffix:]
	}
	header.Name = dns.CanonicalName(header.Name)
	for _, name := range canonicalRDATANames(record) {
		*name = dns.CanonicalName(*name)
	}
	return record
}

// canonicalRDATANames lists the names inside record's RDATA that the
// canonical form lowercases: the types in RFC 4034 section 6.2, less HINFO,
// which holds no names (RFC 6840 section 5.1), and the obsolete NXT and A6,
// which miekg/dns does not lowercase either.
func canonicalRDATANames(record dns.RR) []*string {
	switch typed := record.(type) {
	case *dns.NS:
		return []*string{&typed.Ns}
	case *dns.MD:
		return []*string{&typed.Md}
	case *dns.MF:
		return []*string{&typed.Mf}
	case *dns.CNAME:
		return []*string{&typed.Target}
	case *dns.SOA:
		return []*string{&typed.Ns, &typed.Mbox}
	case *dns.MB:
		return []*string{&typed.Mb}
	case *dns.MG:
		return []*string{&typed.Mg}
	case *dns.MR:
		return []*string{&typed.Mr}
	case *dns.PTR:
		return []*string{&typed.Ptr}
	case *dns.MINFO:
		return []*string{&typed.Rmail, &typed.Email}
	case *dns.MX:
		return []*string{&typed.Mx}
	case *dns.RP:
		return []*string{&typed.Mbox, &typed.Txt}
	case *dns.AFSDB:
		return []*string{&typed.Hostname}
	case *dns.RT:
		return []*string{&typed.Host}
	case *dns.SIG:
		return []*string{&typed.SignerName}
	case *dns.PX:
		return []*string{&typed.Map822, &typed.Mapx400}
	case *dns.NAPTR:
		return []*string{&typed.Replacement}
	case *dns.KX:
		return []*string{&typed.Exchanger}
	case *dns.SRV:
		return []*string{&typed.Target}
	case *dns.DNAME:
		return []*string{&typed.Target}
	default:
		return nil
	}
}
