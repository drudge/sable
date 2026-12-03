package dnsserver

import "github.com/miekg/dns"

// validatedAlgorithm reports a DNSKEY algorithm the validator verifies.
// RSASHA1 and RSASHA1-NSEC3-SHA1 are left out on purpose: RFC 9905 has
// validating resolvers treat them as unsupported, so a zone that only has
// SHA-1 keys is insecure rather than secure. Every other algorithm is one
// miekg/dns cannot verify (RSAMD5, DSA, ECC-GOST, Ed448) or one that does not
// exist yet, such as a post-quantum algorithm.
func validatedAlgorithm(algorithm uint8) bool {
	switch algorithm {
	case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	default:
		return false
	}
}

// validatedDigest reports a DS digest type the validator can compute. SHA-1
// stays: RFC 9905 keeps it for validation, and preferredDS already drops it
// when a SHA-256 or SHA-384 digest is also there.
func validatedDigest(digest uint8) bool {
	switch digest {
	case dns.SHA1, dns.SHA256, dns.SHA384:
		return true
	default:
		return false
	}
}

// supportedDS keeps the DS records the validator can follow. When none are
// left, RFC 4035 section 5.2 and RFC 6840 section 5.2 make the delegation
// insecure rather than bogus: a zone signed with an algorithm this resolver
// does not know, such as Ed448 or a future post-quantum one, still resolves.
func supportedDS(records []*dns.DS) []*dns.DS {
	result := make([]*dns.DS, 0, len(records))
	for _, record := range records {
		if validatedAlgorithm(record.Algorithm) && validatedDigest(record.DigestType) {
			result = append(result, record)
		}
	}
	return result
}

// supportedAnchors keeps the trust anchors the validator can follow, by the
// same rules as supportedDS. A configured anchor with none left makes its
// zone insecure.
func supportedAnchors(anchors []dns.RR) []dns.RR {
	result := make([]dns.RR, 0, len(anchors))
	for _, anchor := range anchors {
		switch typed := anchor.(type) {
		case *dns.DNSKEY:
			if validatedAlgorithm(typed.Algorithm) {
				result = append(result, anchor)
			}
		case *dns.DS:
			if validatedAlgorithm(typed.Algorithm) && validatedDigest(typed.DigestType) {
				result = append(result, anchor)
			}
		}
	}
	return result
}

// supportedKeys keeps the zone keys whose algorithm the validator verifies,
// so an RRset signed only by an RSASHA1 key in a zone that also has a
// supported key does not count as secure.
func supportedKeys(keys []*dns.DNSKEY) []*dns.DNSKEY {
	result := make([]*dns.DNSKEY, 0, len(keys))
	for _, key := range keys {
		if validatedAlgorithm(key.Algorithm) {
			result = append(result, key)
		}
	}
	return result
}
