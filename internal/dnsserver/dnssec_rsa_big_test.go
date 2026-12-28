package dnsserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The lv. DNSKEY RRset, its RRSIG, and the DS in the root as served on
// 2026-12-28. Key 42018 has the 5-byte exponent 2^32+1.
const (
	lvKSK = "BQEAAAAByLU9dUcHHcl1eLgjLidTJKlwxsU9a580xierZ+WyfRBI47L3LLXAZZ0ub6Sea3qKP2mhP5ZBG/reXvyh3OSlHa39WoMiUUZFcuouCajBg7XeLGVPL4U1Ja1UW9wq/Oc8WU1dq4e+2Q8Dt8tipFvbL0AD0BhJAsfQuT3wpere" +
		"dwQAUKId0/JQOFNTWhEJaYN2P5IIhyRKWQp8OhtKmdNYQ5jfqqpXVO4zyqV+4ZxWurXJS8c7bKrE3OAewWEGAtTjeElfQ2CFAKWVjMOLeZ86+mgw7p3UHhGB+KuRaKg6fAtTcQYBF78Xe40wuj9EgGL19mp9v6tDwFe+Epow4SFSPQ=="
	lvZSK = "AwEAAcDygkF9GrWafQuFEgldV8cU2zKs//pQvWGt6Mr12kw+IH3ILlzGQodUem6BhD0/zEsbfy/KiHiQ7QbcXBn7etz70bmHzb/ovH3//uNfjFfUgBdcFbtTRoYA1Hk67ibAI/1phRsOkdycOnk85monJ8fakMVG+7IMoeAcp2S+XBKM" +
		"fK7aaMTCjG8nRmVyw4m2PnHiiGrwPfEJQBy80SuSbECn5CMMYhmpLn9EzvW33itnM3lCy2rBZj2spPiCzlZEnTeLNgp/Tao45kselo6zN+WhmDLzi2Om86wnO5YYCtadCKVZAWNAc4gMC5OKKPIV8WMuIrcyMp5NI89nioHf+zM="
	lvSignature = "x8qBk81Q4TSswXN/M5qCUm2/UviMOsHE33Js77L2BoN+e3xlTP6qdibQMqjMRvyK7YqOZij5OLOpW7JhYZbXlyC06QwZp1YPPS8D7dU8NiOaYVTxPPPQ2SMGDlH0yiH+mer86h+jNJQ67Kj/83kPCLQjFY79Io7LcAqbuIkhEUnlIxxe" +
		"BaOzhW65uJSjBMZg6I5CK6AezeY1zJ7Kxg7dxICZ1oeDpejEoy2LpcYdhNNZdSGNqNyRNvkmtNqCzUj7w2C5blMMHLi5fJOZzQMo757639BNvQLDHYTGrjCzb0weBbue7C5O9Nn3nV1zajSodNXDaEFb+ReGF4VBFFq/QQ=="

	lvKSKRecord   = "lv. 1800 IN DNSKEY 257 3 8 " + lvKSK
	lvZSKRecord   = "lv. 1800 IN DNSKEY 256 3 8 " + lvZSK
	lvRRSIGRecord = "lv. 1800 IN RRSIG DNSKEY 8 1 1800 20270106011807 20261227002658 42018 lv. " + lvSignature
	lvDSRecord    = "lv. 86400 IN DS 42018 8 2 7E932A4F9CF9B1CD047C277E3CD323A53D42347D47C7BF1DD6018FF4B344FC1C"
)

func mustRecord[T dns.RR](t *testing.T, text string) T {
	t.Helper()
	record, err := dns.NewRR(text)
	if err != nil {
		t.Fatal(err)
	}
	return record.(T)
}

func TestDNSSECLargeRSAExponentVerifiesLV(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ksk := mustRecord[*dns.DNSKEY](t, lvKSKRecord)
	zsk := mustRecord[*dns.DNSKEY](t, lvZSKRecord)
	signature := mustRecord[*dns.RRSIG](t, lvRRSIGRecord)
	rrset := []dns.RR{ksk, zsk}

	if ksk.KeyTag() != 42018 {
		t.Fatalf("KeyTag() = %d, want 42018", ksk.KeyTag())
	}
	if err := signature.Verify(ksk, rrset); !errors.Is(err, dns.ErrKey) {
		t.Fatalf("miekg/dns Verify() = %v; if it handles this key now, drop verifyRRSIGLargeExponent", err)
	}
	if err := verifyRRSIG(signature, ksk, rrset); err != nil {
		t.Fatalf("verifyRRSIG() = %v", err)
	}

	root := newValidatorTestKey(t, ".")
	validator := validatorWithAnchor(t, root, now)
	response := new(dns.Msg)
	response.SetQuestion("lv.", dns.TypeDNSKEY)
	response.SetReply(response)
	response.Answer = []dns.RR{ksk, zsk, signature}
	query := mapValidatorQuery(map[string]*dns.Msg{
		validatorQueryKey(".", dns.TypeDNSKEY):   validatorDNSKEYResponse(t, now, root),
		validatorQueryKey("lv.", dns.TypeDS):     signedDSResponse(t, now, root, mustRecord[*dns.DS](t, lvDSRecord)),
		validatorQueryKey("lv.", dns.TypeDNSKEY): response,
	})
	state, err := validator.validate(context.Background(), response, response.Question[0], query)
	if err != nil || state != validationSecure {
		t.Fatalf("validate() = %v, %v; want secure", state, err)
	}
}

// bigRSASigner signs PKCS #1 v1.5 with any exponent, which crypto/rsa will
// not. encode replaces the correct encoding when a test needs a wrong one.
type bigRSASigner struct {
	modulus, private *big.Int
	encode           func(size int, digestInfo []byte) []byte
}

func (signer bigRSASigner) Public() crypto.PublicKey { return nil }

func (signer bigRSASigner) Sign(_ io.Reader, digest []byte, options crypto.SignerOpts) ([]byte, error) {
	prefix := sha256DigestInfo
	if options.HashFunc() == crypto.SHA512 {
		prefix = sha512DigestInfo
	}
	encode := signer.encode
	if encode == nil {
		encode = pkcs1Encoding
	}
	size := (signer.modulus.BitLen() + 7) / 8
	message := new(big.Int).SetBytes(encode(size, slices.Concat(prefix, digest)))
	return message.Exp(message, signer.private, signer.modulus).FillBytes(make([]byte, size)), nil
}

func pkcs1Encoding(size int, digestInfo []byte) []byte {
	padding := bytes.Repeat([]byte{0xff}, size-len(digestInfo)-3)
	return slices.Concat([]byte{0, 1}, padding, []byte{0}, digestInfo)
}

func rsaKeyData(exponent, modulus []byte) string {
	length := []byte{byte(len(exponent))}
	if len(exponent) > 255 {
		length = []byte{0, byte(len(exponent) >> 8), byte(len(exponent))}
	}
	return base64.StdEncoding.EncodeToString(slices.Concat(length, exponent, modulus))
}

func newBigRSATestKey(t *testing.T, owner string, algorithm uint8, exponent *big.Int, bits int) validatorTestKey {
	t.Helper()
	one := big.NewInt(1)
	for {
		p, err := rand.Prime(rand.Reader, bits/2)
		if err != nil {
			t.Fatal(err)
		}
		q, err := rand.Prime(rand.Reader, bits/2)
		if err != nil {
			t.Fatal(err)
		}
		totient := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		private := new(big.Int).ModInverse(exponent, totient)
		if p.Cmp(q) == 0 || private == nil {
			continue
		}
		modulus := new(big.Int).Mul(p, q)
		key := &dns.DNSKEY{
			Hdr:   dns.RR_Header{Name: owner, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
			Flags: 257, Protocol: 3, Algorithm: algorithm,
			PublicKey: rsaKeyData(exponent.Bytes(), modulus.Bytes()),
		}
		if key.KeyTag() == 0 { // miekg/dns will not sign with key tag 0.
			continue
		}
		return validatorTestKey{key: key, private: bigRSASigner{modulus: modulus, private: private}}
	}
}

// exponentWithBits is 2^(bits-1)+1, odd and exactly that long.
func exponentWithBits(bits uint) *big.Int {
	exponent := new(big.Int).Lsh(big.NewInt(1), bits-1)
	return exponent.SetBit(exponent, 0, 1)
}

func TestDNSSECLargeRSAExponentSecuresAZone(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	for _, algorithm := range []uint8{dns.RSASHA256, dns.RSASHA512} {
		for name, exponent := range map[string]*big.Int{
			"32 bits": big.NewInt(0x80000001), "33 bits": exponentWithBits(33), "256 bits": exponentWithBits(256),
		} {
			t.Run(dns.AlgorithmToString[algorithm]+" "+name, func(t *testing.T) {
				t.Parallel()
				root := newValidatorTestKey(t, ".")
				zone := newBigRSATestKey(t, "demo.", algorithm, exponent, 1024)
				validator := validatorWithAnchor(t, root, now)
				query := mapValidatorQuery(map[string]*dns.Msg{
					validatorQueryKey(".", dns.TypeDNSKEY):     validatorDNSKEYResponse(t, now, root),
					validatorQueryKey("demo.", dns.TypeDS):     validatorDSResponse(t, now, root, zone),
					validatorQueryKey("demo.", dns.TypeDNSKEY): validatorDNSKEYResponse(t, now, zone),
				})
				// The DNSKEY RRset goes through verifyWithKeys and the
				// answer through validateRRSet.
				answer := validatorSignedResponse(t, now, zone, "www.demo.", dns.TypeA, "192.0.2.10")
				if state, err := validator.validate(context.Background(), answer, answer.Question[0], query); err != nil || state != validationSecure {
					t.Fatalf("validate() = %v, %v; want secure", state, err)
				}
				answer.Answer[0] = validatorA("www.demo.", "192.0.2.66")
				if state, err := validator.validate(context.Background(), answer, answer.Question[0], query); err == nil || state != validationBogus {
					t.Fatalf("altered answer validate() = %v, %v; want bogus", state, err)
				}
			})
		}
	}
}

func TestDNSSECLargeRSAExponentRejectsTampering(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	zone := newBigRSATestKey(t, "demo.", dns.RSASHA256, exponentWithBits(33), 1024)
	other := newBigRSATestKey(t, "demo.", dns.RSASHA256, exponentWithBits(33), 1024)
	modulus := zone.private.(bigRSASigner).modulus

	type parts struct {
		signature *dns.RRSIG
		key       *dns.DNSKEY
		rrset     []dns.RR
	}
	// retag follows a changed key, so the check under test is the one that
	// refuses it and not the key tag.
	retag := func(p *parts) { p.signature.KeyTag = p.key.KeyTag() }
	editSignature := func(p *parts, edit func([]byte) []byte) {
		contents, err := base64.StdEncoding.DecodeString(p.signature.Signature)
		if err != nil {
			t.Fatal(err)
		}
		p.signature.Signature = base64.StdEncoding.EncodeToString(edit(contents))
	}
	for name, test := range map[string]struct {
		change func(*parts)
		want   error
	}{
		"untouched":         {func(*parts) {}, nil},
		"signature byte":    {func(p *parts) { editSignature(p, func(b []byte) []byte { b[40] ^= 1; return b }) }, rsa.ErrVerification},
		"short signature":   {func(p *parts) { editSignature(p, func(b []byte) []byte { return b[1:] }) }, rsa.ErrVerification},
		"padded signature":  {func(p *parts) { editSignature(p, func(b []byte) []byte { return append([]byte{0}, b...) }) }, rsa.ErrVerification},
		"empty signature":   {func(p *parts) { p.signature.Signature = "" }, rsa.ErrVerification},
		"invalid base64":    {func(p *parts) { p.signature.Signature = "!" }, rsa.ErrVerification},
		"signature is n":    {func(p *parts) { editSignature(p, func([]byte) []byte { return modulus.Bytes() }) }, rsa.ErrVerification},
		"altered record":    {func(p *parts) { p.rrset[0] = validatorA("www.demo.", "192.0.2.66") }, rsa.ErrVerification},
		"added record":      {func(p *parts) { p.rrset = append(p.rrset, validatorA("www.demo.", "192.0.2.66")) }, rsa.ErrVerification},
		"original TTL":      {func(p *parts) { p.signature.OrigTtl++ }, rsa.ErrVerification},
		"expiration":        {func(p *parts) { p.signature.Expiration++ }, rsa.ErrVerification},
		"another key":       {func(p *parts) { p.key = other.key; retag(p) }, rsa.ErrVerification},
		"key tag":           {func(p *parts) { p.signature.KeyTag++ }, dns.ErrKey},
		"signature alg":     {func(p *parts) { p.signature.Algorithm = dns.RSASHA512 }, dns.ErrKey},
		"both algs changed": {func(p *parts) { p.signature.Algorithm = dns.RSASHA512; p.key.Algorithm = dns.RSASHA512; retag(p) }, rsa.ErrVerification},
		"RSASHA1":           {func(p *parts) { p.signature.Algorithm = dns.RSASHA1; p.key.Algorithm = dns.RSASHA1; retag(p) }, dns.ErrKey},
		"key class":         {func(p *parts) { p.key.Hdr.Class = dns.ClassCHAOS }, dns.ErrKey},
		"protocol":          {func(p *parts) { p.key.Protocol = 2; retag(p) }, dns.ErrKey},
		"zone flag":         {func(p *parts) { p.key.Flags = 1; retag(p) }, dns.ErrKey},
		"signer":            {func(p *parts) { p.signature.SignerName = "other." }, dns.ErrKey},
		"signer and key":    {func(p *parts) { p.signature.SignerName = "other."; p.key.Hdr.Name = "other." }, dns.ErrRRset},
		"covered type":      {func(p *parts) { p.signature.TypeCovered = dns.TypeAAAA }, dns.ErrRRset},
		"signature owner":   {func(p *parts) { p.signature.Hdr.Name = "mail.demo." }, dns.ErrRRset},
		"signature class":   {func(p *parts) { p.signature.Hdr.Class = dns.ClassCHAOS; p.key.Hdr.Class = dns.ClassCHAOS }, dns.ErrRRset},
		"too many labels":   {func(p *parts) { p.signature.Labels = 3 }, dns.ErrRRset},
		"fewer labels":      {func(p *parts) { p.signature.Labels = 1 }, rsa.ErrVerification},
		"mixed RRset":       {func(p *parts) { p.rrset = append(p.rrset, validatorA("mail.demo.", "192.0.2.10")) }, dns.ErrRRset},
		"empty RRset":       {func(p *parts) { p.rrset = nil }, dns.ErrRRset},
	} {
		t.Run(name, func(t *testing.T) {
			rrset := []dns.RR{validatorA("www.demo.", "192.0.2.10")}
			p := &parts{signature: signValidatorRRSet(t, now, zone, rrset), key: dns.Copy(zone.key).(*dns.DNSKEY), rrset: rrset}
			test.change(p)
			if err := verifyRRSIG(p.signature, p.key, p.rrset); !errors.Is(err, test.want) {
				t.Fatalf("verifyRRSIG() = %v, want %v", err, test.want)
			}
			// miekg/dns stops at the exponent before most of these, so the
			// fallback has to hold up without it.
			if test.want != nil && verifyRRSIGLargeExponent(p.signature, p.key, p.rrset) == nil {
				t.Fatal("verifyRRSIGLargeExponent() accepted it")
			}
		})
	}
}

func TestDNSSECLargeRSAExponentRejectsBadPadding(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	zone := newBigRSATestKey(t, "demo.", dns.RSASHA256, exponentWithBits(33), 1024)
	signer := zone.private.(bigRSASigner)
	edit := func(index int, value byte) func(int, []byte) []byte {
		return func(size int, digestInfo []byte) []byte {
			encoded := pkcs1Encoding(size, digestInfo)
			encoded[index] = value
			return encoded
		}
	}
	for name, encode := range map[string]func(int, []byte) []byte{
		"block type":      edit(1, 2),
		"padding byte":    edit(20, 0xfe),
		"early separator": edit(20, 0),
		"no padding":      func(size int, digestInfo []byte) []byte { return digestInfo },
		"trailing garbage": func(size int, digestInfo []byte) []byte {
			return append(pkcs1Encoding(size-8, digestInfo), make([]byte, 8)...)
		},
		"bare digest": func(size int, digestInfo []byte) []byte {
			return pkcs1Encoding(size, digestInfo[len(sha256DigestInfo):])
		},
		"SHA-512 prefix": func(size int, digestInfo []byte) []byte {
			return pkcs1Encoding(size, slices.Concat(sha512DigestInfo, digestInfo[len(sha256DigestInfo):]))
		},
	} {
		t.Run(name, func(t *testing.T) {
			signer.encode = encode
			rrset := []dns.RR{validatorA("www.demo.", "192.0.2.10")}
			signature := signValidatorRRSet(t, now, validatorTestKey{key: zone.key, private: signer}, rrset)
			if err := verifyRRSIG(signature, zone.key, rrset); !errors.Is(err, rsa.ErrVerification) {
				t.Fatalf("verifyRRSIG() = %v, want %v", err, rsa.ErrVerification)
			}
		})
	}
}

func TestDNSSECLargeRSAExponentRejectsMalformedKeys(t *testing.T) {
	t.Parallel()
	exponent := exponentWithBits(33).Bytes()
	modulus := bytes.Repeat([]byte{0xff}, 128)
	encode := func(parts ...[]byte) string { return base64.StdEncoding.EncodeToString(slices.Concat(parts...)) }
	even := bytes.Repeat([]byte{0xfe}, 128)

	for name, test := range map[string]struct {
		data  string
		valid bool
	}{
		"valid":                   {rsaKeyData(exponent, modulus), true},
		"valid long length form":  {encode([]byte{0, 0, 5}, exponent, modulus), true},
		"valid 4096-bit modulus":  {rsaKeyData(exponent, bytes.Repeat([]byte{0xff}, 512)), true},
		"empty":                   {"", false},
		"not base64":              {"!", false},
		"truncated length":        {encode([]byte{0, 1}), false},
		"zero length":             {encode([]byte{0, 0, 0}, modulus), false},
		"exponent past the end":   {encode([]byte{0, 0xff, 0xff}, exponent, modulus), false},
		"no modulus":              {encode([]byte{5}, exponent), false},
		"exponent leading zero":   {rsaKeyData(append([]byte{0}, exponent...), modulus), false},
		"even exponent":           {rsaKeyData([]byte{1, 0, 0, 0, 0}, modulus), false},
		"ordinary exponent":       {rsaKeyData([]byte{1, 0, 1}, modulus), false},
		"largest 31-bit exponent": {rsaKeyData([]byte{0x7f, 0xff, 0xff, 0xff}, modulus), false},
		"257-bit exponent":        {rsaKeyData(exponentWithBits(257).Bytes(), modulus), false},
		"exponent above modulus":  {rsaKeyData(exponentWithBits(1100).Bytes(), modulus), false},
		"modulus leading zero":    {rsaKeyData(exponent, append([]byte{0}, modulus...)), false},
		"even modulus":            {rsaKeyData(exponent, even), false},
		"1023-bit modulus":        {rsaKeyData(exponent, append([]byte{0x7f}, modulus[1:]...)), false},
		"modulus over 4096 bits":  {rsaKeyData(exponent, bytes.Repeat([]byte{0xff}, 513)), false},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := largeExponentRSAKey(&dns.DNSKEY{PublicKey: test.data})
			if test.valid && err != nil || !test.valid && !errors.Is(err, dns.ErrKey) {
				t.Fatalf("largeExponentRSAKey() = %v, want valid %v", err, test.valid)
			}
		})
	}
}

// The signatures here are made over miekg/dns's canonical form, so each case
// also checks rrsigSignedData against it.
func TestDNSSECLargeRSAExponentCanonicalForm(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	zone := newBigRSATestKey(t, "demo.", dns.RSASHA256, exponentWithBits(33), 1024)
	for name, records := range map[string][]string{
		"multiple records": {"A 192.0.2.30", "A 192.0.2.4", "A 192.0.2.100"},
		"varied lengths":   {`TXT "zz"`, `TXT "a" "longer text"`, `TXT "B"`},
		"duplicates":       {"MX 10 Mail.Demo.", "MX 5 mail.demo.", "MX 10 mail.demo."},
		"NS":               {"NS Ns1.Demo."}, "MD": {"MD Host.Demo."}, "MF": {"MF Host.Demo."},
		"CNAME": {"CNAME Host.Demo."}, "SOA": {"SOA Ns1.Demo. Admin.Demo. 1 2 3 4 5"},
		"MB": {"MB Host.Demo."}, "MG": {"MG Host.Demo."}, "MR": {"MR Host.Demo."}, "PTR": {"PTR Host.Demo."},
		"MINFO": {"MINFO Admin.Demo. Errors.Demo."}, "RP": {"RP Admin.Demo. Text.Demo."},
		"AFSDB": {"AFSDB 1 Host.Demo."}, "RT": {"RT 1 Host.Demo."}, "PX": {"PX 1 Host.Demo. X400.Demo."},
		"NAPTR": {`NAPTR 1 1 "S" "SIP+D2U" "" Host.Demo.`}, "KX": {"KX 1 Host.Demo."},
		"SRV": {"SRV 1 1 53 Host.Demo."}, "DNAME": {"DNAME Host.Demo."},
		"HINFO keeps case": {`HINFO "Intel" "Linux"`}, "SVCB keeps case": {"SVCB 1 Host.Demo."},
	} {
		t.Run(name, func(t *testing.T) {
			var rrset []dns.RR
			for _, record := range records {
				rrset = append(rrset, mustRecord[dns.RR](t, "Www.Demo. 300 IN "+record))
			}
			signature := signValidatorRRSet(t, now, zone, rrset)
			slices.Reverse(rrset)
			for _, record := range rrset {
				record.Header().Ttl = 7 // A cache counted it down.
			}
			if err := verifyRRSIG(signature, zone.key, rrset); err != nil {
				t.Fatalf("verifyRRSIG() = %v", err)
			}
		})
	}

	for _, owner := range []string{"www.demo.", "A.b.C.demo.", "*.demo."} {
		record, signature := wildcardAnswer(t, now, zone, validatorA("*.demo.", "192.0.2.10"), owner)
		if err := verifyRRSIG(signature, zone.key, []dns.RR{record}); err != nil {
			t.Fatalf("wildcard answer for %s: verifyRRSIG() = %v", owner, err)
		}
	}
}
