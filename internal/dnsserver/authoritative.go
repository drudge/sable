package dnsserver

import (
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/drudge/sable/internal/dnsname"
	zonemodel "github.com/drudge/sable/internal/zone"
)

// AuthoritativeOwner resolves a zone record's owner name to a lowercase FQDN
// without a trailing dot, handling @, relative labels, wildcards, and names
// already written out in full.
func AuthoritativeOwner(zoneName, recordName string) (string, error) {
	recordName = strings.TrimSpace(strings.ToLower(recordName))
	if recordName == "" || recordName == "@" {
		return zoneName, nil
	}
	absolute := strings.HasSuffix(recordName, ".")
	recordName = strings.TrimSuffix(recordName, ".")
	normalized, err := dnsname.NormalizeOwner(recordName)
	if err != nil {
		return "", err
	}
	if absolute {
		return normalized, nil
	}
	if normalized == zoneName || strings.HasSuffix(normalized, "."+zoneName) {
		return normalized, nil
	}
	return normalized + "." + zoneName, nil
}

func (runtime *Runtime) authoritativeResponse(request *dns.Msg) (*dns.Msg, bool) {
	return runtime.authoritativeResponseFor(request, questionName(request))
}

// authoritativeResponseFor is authoritativeResponse for a caller that already
// holds the normalized question name.
func (runtime *Runtime) authoritativeResponseFor(request *dns.Msg, queryName string) (*dns.Msg, bool) {
	if request.Opcode != dns.OpcodeQuery || len(request.Question) != 1 {
		return nil, false
	}
	question := request.Question[0]
	if question.Qclass != dns.ClassINET && question.Qclass != dns.ClassANY {
		return nil, false
	}
	zone := runtime.authoritativeZoneFor(queryName)
	if zone == nil {
		return nil, false
	}
	if zone.kind == "catalog" {
		// A catalog zone exists only to be transferred. Answering ordinary
		// queries would hand any client the list of every zone the fleet
		// serves, so the whole subtree is refused instead.
		refusal := new(dns.Msg)
		refusal.SetReply(request)
		refusal.Rcode = dns.RcodeRefused
		return refusal, true
	}
	if zone.forwardsQuestion(queryName, question.Qtype, time.Now()) {
		return nil, false
	}
	response := new(dns.Msg)
	response.SetReply(request)
	response.Authoritative = true
	response.RecursionAvailable = true
	now := time.Now()
	records, wildcardOwner, nameExists := zone.recordsAt(queryName, now)
	if !nameExists {
		response.Rcode = dns.RcodeNameError
		response.Ns = zone.nameErrorAuthority(queryName, requestWantsDNSSEC(request), now)
		return response, true
	}
	chain := runtime.authoritativeAnswer(response, records, queryName, question.Qtype, now)
	if chain.dangling != nil {
		// RFC 6604: the rcode describes the last name in the chain, and the
		// aliases that led there stay in the answer section.
		response.Rcode = dns.RcodeNameError
		response.Ns = chain.dangling.nameErrorAuthority(chain.danglingName, requestWantsDNSSEC(request), now)
	}
	if chain.noData != nil {
		// RFC 2308 section 2.2: a chain ending on a name with nothing of the
		// asked type is NODATA for that last name, so the authority carries
		// its zone's SOA and, when signed, the proof that the type is absent.
		response.Ns = chain.noData.noDataAuthority(chain.noDataName, chain.noDataWildcard, requestWantsDNSSEC(request), now)
	}
	if len(response.Answer) == 0 {
		response.Ns = zone.noDataAuthority(queryName, wildcardOwner, requestWantsDNSSEC(request), now)
	} else if requestWantsDNSSEC(request) && zone.signed && question.Qtype != dns.TypeRRSIG && question.Qtype != dns.TypeANY {
		zone.signAnswer(response, chain, queryName, wildcardOwner, now)
	}
	return response, true
}

// authoritativeAnswer fills the answer section from the records at the
// question's name. An alias with no records of the asked type is chased, and
// the chain it followed is returned.
func (runtime *Runtime) authoritativeAnswer(response *dns.Msg, records map[uint16][]authoritativeRecord, queryName string, qtype uint16, now time.Time) cnameChain {
	if qtype == dns.TypeANY {
		for _, typed := range records {
			response.Answer = append(response.Answer, cloneRecords(typed, queryName, now)...)
		}
		return cnameChain{}
	}
	response.Answer = append(response.Answer, cloneRecords(records[qtype], queryName, now)...)
	if qtype == dns.TypeCNAME || len(response.Answer) > 0 {
		return cnameChain{}
	}
	aliases := cloneRecords(records[dns.TypeCNAME], queryName, now)
	response.Answer = append(response.Answer, aliases...)
	// RFC 1034 4.3.2 step 3a: an alias answer has to restart the lookup at
	// the canonical name so the address rides along in the same reply. A
	// stub resolver such as glibc's or Go's reads a lone CNAME as "no
	// address" and gives up instead of asking a second time.
	return runtime.chaseCNAME(response, queryName, aliases, qtype, now)
}

// nameErrorAuthority is the authority section of an NXDOMAIN for name: the
// zone's SOA and, for a signed zone and a DNSSEC client, the denial proof.
func (zone *authoritativeZone) nameErrorAuthority(name string, wantsDNSSEC bool, now time.Time) []dns.RR {
	authority := cloneRecords(zone.soa, "", now)
	if wantsDNSSEC && zone.signed {
		authority = append(authority, zone.signaturesFor(zone.name, dns.TypeSOA, "", now)...)
		authority = append(authority, zone.negativeProof(name, false, now)...)
	}
	return authority
}

// noDataAuthority is the authority section of a NODATA answer for name: the
// zone's SOA and, for a signed zone and a DNSSEC client, the proof that the
// type is absent, taken from the wildcard the name expanded from if any.
func (zone *authoritativeZone) noDataAuthority(name, wildcardOwner string, wantsDNSSEC bool, now time.Time) []dns.RR {
	authority := cloneRecords(zone.soa, "", now)
	if wantsDNSSEC && zone.signed {
		authority = append(authority, zone.signaturesFor(zone.name, dns.TypeSOA, "", now)...)
		if wildcardOwner != "" {
			authority = append(authority, zone.wildcardNoDataProof(name, wildcardOwner, now)...)
		} else {
			authority = append(authority, zone.negativeProof(name, true, now)...)
		}
	}
	return authority
}

// signAnswer adds the signatures for every RRset in a signed zone's answer,
// and the proofs for any wildcard the answer was expanded from.
func (zone *authoritativeZone) signAnswer(response *dns.Msg, chain cnameChain, queryName, wildcardOwner string, now time.Time) {
	covered := make(map[string]struct{})
	for _, answer := range response.Answer {
		key := signingRecordKey(answer.Header().Name, answer.Header().Rrtype)
		if _, exists := covered[key]; exists || answer.Header().Rrtype == dns.TypeRRSIG {
			continue
		}
		covered[key] = struct{}{}
		owner := normalizeName(answer.Header().Name)
		// A chased hop can live in a different zone than the question, so it
		// has to be signed with the keys of whichever zone actually owns it.
		signer := zone
		if hop := chain.zones[owner]; hop != nil {
			signer = hop
		}
		if !signer.signed {
			continue
		}
		// A wildcard's RRSIG is served under the name it answered for, which
		// for a chased hop is the hop's own name, not the question's.
		response.Answer = append(response.Answer, signer.signaturesFor(owner, answer.Header().Rrtype, owner, now)...)
	}
	if wildcardOwner != "" {
		response.Ns = append(response.Ns, zone.wildcardAnswerProof(queryName, now)...)
	}
	for _, hop := range chain.wildcards {
		response.Ns = append(response.Ns, hop.zone.wildcardAnswerProof(hop.name, now)...)
	}
}

// recordsAt resolves the record set an owner name serves inside the zone,
// falling back to a covering wildcard the way a lookup at that name would. It
// reports the wildcard owner it expanded from, if any, and whether the name
// exists at all so callers can tell empty-but-present (NODATA) from missing
// (NXDOMAIN).
func (zone *authoritativeZone) recordsAt(name string, now time.Time) (map[uint16][]authoritativeRecord, string, bool) {
	records := zone.records[name]
	if hasActiveRecords(records, now) {
		return records, "", true
	}
	if _, ownerExists := zone.owners[name]; ownerExists {
		return map[uint16][]authoritativeRecord{}, "", true
	}
	records, wildcardOwner := zone.wildcardRecords(name, now)
	return records, wildcardOwner, records != nil
}

// chainHop names one link of an alias chain together with the zone that owns it.
type chainHop struct {
	name string
	zone *authoritativeZone
}

// cnameChain records what following an alias chain through this node's own zones
// added to an answer: which zone owns each hop, so DNSSEC signs with the right
// keys, which hops came from a wildcard, and whether the chain dead-ended on a
// name that does not exist or on one with nothing of the asked type.
type cnameChain struct {
	zones          map[string]*authoritativeZone
	wildcards      []chainHop
	dangling       *authoritativeZone
	danglingName   string
	noData         *authoritativeZone
	noDataName     string
	noDataWildcard string
}

// chaseCNAME follows an alias chain across the zones this node is authoritative
// for, appending every hop to the answer until it reaches the requested type,
// leaves local authority, or dead-ends. A target outside those zones is left
// alone, because resolving it is the querying resolver's job, not ours.
func (runtime *Runtime) chaseCNAME(response *dns.Msg, owner string, aliases []dns.RR, qtype uint16, now time.Time) cnameChain {
	// Long enough for the alias chains real deployments build, short enough that
	// a mistyped record cannot make a single query walk an entire zone.
	const maxChainDepth = 16
	chain := cnameChain{zones: make(map[string]*authoritativeZone, 2)}
	visited := map[string]struct{}{owner: {}}
	target := firstCNAMETarget(aliases)
	for depth := 0; target != "" && depth < maxChainDepth; depth++ {
		if _, seen := visited[target]; seen {
			// A loop never reaches an address, so stop here instead of walking to
			// the depth cap on every query that touches it.
			return chain
		}
		visited[target] = struct{}{}
		zone := runtime.authoritativeZoneFor(target)
		if zone == nil || zone.kind == "catalog" || zone.forwardsQuestion(target, qtype, now) {
			return chain
		}
		records, wildcardOwner, nameExists := zone.recordsAt(target, now)
		if !nameExists {
			chain.dangling, chain.danglingName = zone, target
			return chain
		}
		answers := cloneRecords(records[qtype], target, now)
		aliased := false
		if len(answers) == 0 {
			answers = cloneRecords(records[dns.TypeCNAME], target, now)
			aliased = len(answers) > 0
		}
		if len(answers) == 0 {
			// The name exists but holds nothing of the requested type, which is a
			// NODATA answer carrying just the chain we have so far.
			chain.noData, chain.noDataName, chain.noDataWildcard = zone, target, wildcardOwner
			return chain
		}
		response.Answer = append(response.Answer, answers...)
		chain.zones[target] = zone
		if wildcardOwner != "" {
			chain.wildcards = append(chain.wildcards, chainHop{name: target, zone: zone})
		}
		if !aliased {
			return chain
		}
		target = firstCNAMETarget(answers)
	}
	return chain
}

func firstCNAMETarget(records []dns.RR) string {
	for _, record := range records {
		if alias, ok := record.(*dns.CNAME); ok {
			return normalizeName(alias.Target)
		}
	}
	return ""
}

func (zone *authoritativeZone) forwardsQuestion(name string, qtype uint16, now time.Time) bool {
	if zonemodel.IsForwarderType(zone.kind) {
		records, _, _ := zone.recordsAt(name, now)
		if anyActive(records[qtype], now) || anyActive(records[dns.TypeCNAME], now) || qtype == dns.TypeANY && hasActiveRecords(records, now) {
			return false
		}
	}
	return zone.forwards(name)
}

// localNameError turns an upstream NXDOMAIN into NODATA when the question's
// name exists in a Forwarder zone's own records. Such a zone answers the types
// it holds and forwards the rest, and an upstream that has never heard of a
// local-only name answers those with NXDOMAIN. Passing that on would tell the
// client the name it just resolved does not exist, so an A-only override would
// fail every AAAA lookup. RFC 2308 section 2.2 calls for NOERROR with the
// zone's SOA instead. It reports whether it rewrote the response.
func (runtime *Runtime) localNameError(request, response *dns.Msg) bool {
	if response.Rcode != dns.RcodeNameError || len(response.Answer) != 0 || len(request.Question) != 1 {
		return false
	}
	name := questionName(request)
	zone := runtime.authoritativeZoneFor(name)
	if zone == nil || !zonemodel.IsForwarderType(zone.kind) {
		return false
	}
	now := time.Now()
	records, _, exists := zone.recordsAt(name, now)
	// An owner whose only record is the FWD routing it holds nothing to
	// answer, so whether that name exists is the upstream's call.
	if !exists || !hasActiveRecords(records, now) && len(zone.forwarders[name]) != 0 {
		return false
	}
	response.Rcode = dns.RcodeSuccess
	response.AuthenticatedData = false
	response.Ns = cloneRecords(zone.soa, "", now)
	return true
}

func (zone *authoritativeZone) forwards(name string) bool {
	for current := name; current != ""; {
		if len(zone.forwarders[current]) != 0 {
			return true
		}
		if current == zone.name {
			return false
		}
		separator := strings.IndexByte(current, '.')
		if separator < 0 {
			return false
		}
		current = current[separator+1:]
	}
	return false
}

func (runtime *Runtime) authoritativeANAMEFor(request *dns.Msg, queryName string) (authoritativeANAME, bool) {
	if request.Opcode != dns.OpcodeQuery || len(request.Question) != 1 {
		return authoritativeANAME{}, false
	}
	question := request.Question[0]
	if question.Qclass != dns.ClassINET || (question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA) {
		return authoritativeANAME{}, false
	}
	zone := runtime.authoritativeZoneFor(queryName)
	if zone == nil {
		return authoritativeANAME{}, false
	}
	now := time.Now()
	for _, alias := range zone.anames[queryName] {
		if alias.expiresAt.IsZero() || alias.expiresAt.After(now) {
			return alias, true
		}
	}
	return authoritativeANAME{}, false
}

func (runtime *Runtime) authoritativeZoneFor(name string) *authoritativeZone {
	for current := name; current != ""; {
		if zone := runtime.zones[current]; zone != nil {
			return zone
		}
		separator := strings.IndexByte(current, '.')
		if separator < 0 {
			return nil
		}
		current = current[separator+1:]
	}
	return nil
}

// wildcardRecords finds the wildcard that answers for name, which only the
// one directly below name's closest encloser can (RFC 4592 section 2.2.1). A
// name that exists between them, an empty non-terminal included, is the
// closest encloser, and a wildcard further up says nothing about names below
// it.
func (zone *authoritativeZone) wildcardRecords(name string, now time.Time) (map[uint16][]authoritativeRecord, string) {
	for current := name; current != zone.name; {
		separator := strings.IndexByte(current, '.')
		if separator < 0 {
			return nil, ""
		}
		current = current[separator+1:]
		if records := zone.records["*."+current]; hasActiveRecords(records, now) {
			return records, "*." + current
		}
		if _, exists := zone.owners[current]; exists {
			return nil, ""
		}
	}
	return nil, ""
}

func hasActiveRecords(records map[uint16][]authoritativeRecord, now time.Time) bool {
	for _, typed := range records {
		if anyActive(typed, now) {
			return true
		}
	}
	return false
}

// anyActive reports whether any of records has not expired, the same test
// cloneRecords applies, without copying them.
func anyActive(records []authoritativeRecord, now time.Time) bool {
	for _, record := range records {
		if record.expiresAt.IsZero() || record.expiresAt.After(now) {
			return true
		}
	}
	return false
}

func cloneRecords(records []authoritativeRecord, owner string, now time.Time) []dns.RR {
	clones := make([]dns.RR, 0, len(records))
	for _, record := range records {
		if !record.expiresAt.IsZero() && !record.expiresAt.After(now) {
			continue
		}
		clone := dns.Copy(record.record)
		if owner != "" && strings.HasPrefix(clone.Header().Name, "*.") {
			clone.Header().Name = dns.Fqdn(owner)
		}
		clones = append(clones, clone)
	}
	return clones
}

func (runtime *Runtime) localResponse(request *dns.Msg) (*dns.Msg, bool) {
	return runtime.localResponseFor(request, questionName(request))
}

// localResponseFor is localResponse for a caller that already holds the
// normalized question name.
func (runtime *Runtime) localResponseFor(request *dns.Msg, name string) (*dns.Msg, bool) {
	if request.Opcode != dns.OpcodeQuery || len(request.Question) != 1 {
		return nil, false
	}
	question := request.Question[0]
	if question.Qclass != dns.ClassINET {
		return nil, false
	}
	records, found := runtime.hosts[name]
	if !found {
		return nil, false
	}
	response := new(dns.Msg)
	response.SetReply(request)
	response.RecursionAvailable = true
	switch question.Qtype {
	case dns.TypeA:
		response.Answer = append(response.Answer, records.ipv4...)
	case dns.TypeAAAA:
		response.Answer = append(response.Answer, records.ipv6...)
	case dns.TypeANY:
		response.Answer = append(response.Answer, records.ipv4...)
		response.Answer = append(response.Answer, records.ipv6...)
	}
	if len(response.Answer) == 0 {
		// The name exists but holds nothing of this type. A NODATA answer
		// needs an SOA for the client to cache it (RFC 2308 section 5).
		response.Ns = []dns.RR{syntheticSOA(question.Name, records.ttl())}
	}
	return response, true
}

func (runtime *Runtime) localHostFor(name string) (localHostRecords, bool) {
	records, found := runtime.hosts[normalizeName(name)]
	return records, found
}
