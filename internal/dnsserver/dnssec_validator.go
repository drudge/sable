package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/drudge/sable/internal/trustanchor"
)

type validationState uint8

const (
	validationIndeterminate validationState = iota
	validationSecure
	validationInsecure
	validationBogus
)

type dnssecQuery func(context.Context, string, uint16) (*dns.Msg, error)

const (
	// maximumRRSetSignatureChecks bounds the RRSIG and DNSKEY pairs tried for
	// one RRset, and maximumSignatureChecks the pairs tried for one answer
	// with its whole chain of trust. Without them a zone publishing many keys
	// that share a key tag, each with many signatures, makes every lookup of
	// it cost billions of verifications (KeyTrap, CVE-2023-50387). A real
	// chain needs a handful of each.
	maximumRRSetSignatureChecks = 8
	maximumSignatureChecks      = 64
	// maximumNSEC3Iterations is the most extra hash rounds an NSEC3 record
	// may ask for. Above it the record proves nothing (RFC 9276 section 3.2),
	// so one with 65,535 rounds cannot make each check cost that many SHA-1
	// operations (CVE-2023-50868).
	maximumNSEC3Iterations = 150
	// maximumDenialNSEC3 caps the NSEC3 records one denial is checked
	// against. A proof needs at most three; more is only extra hashing.
	maximumDenialNSEC3 = 8
	// maximumValidatedZones caps the cached zone states. Expired ones are
	// swept out when it fills.
	maximumValidatedZones = 4096
)

var errSignatureBudget = errors.New("DNSSEC response needs more signature checks than allowed")

// signatureBudget counts the signature checks left for one validation.
type signatureBudget struct{ remaining atomic.Int32 }

type signatureBudgetKey struct{}

// withSignatureBudget gives ctx a fresh budget unless it already carries one,
// so the DS and DNSKEY lookups a validation makes spend from the same pool.
func withSignatureBudget(ctx context.Context) context.Context {
	if _, found := ctx.Value(signatureBudgetKey{}).(*signatureBudget); found {
		return ctx
	}
	budget := &signatureBudget{}
	budget.remaining.Store(maximumSignatureChecks)
	return context.WithValue(ctx, signatureBudgetKey{}, budget)
}

// spendSignatureCheck takes one check from ctx's budget and reports whether
// there was one to take.
func spendSignatureCheck(ctx context.Context) bool {
	budget, found := ctx.Value(signatureBudgetKey{}).(*signatureBudget)
	return !found || budget.remaining.Add(-1) >= 0
}

type validatedZone struct {
	state     validationState
	keys      []*dns.DNSKEY
	expiresAt time.Time
}

type dnssecValidator struct {
	anchors            map[string][]dns.RR
	deletedTrustPoints map[string]struct{}
	negativeAnchors    []string
	now                func() time.Time
	mu                 sync.RWMutex
	zones              map[string]validatedZone
	// zoneInsecure holds negative trust anchors derived from forwarder and stub
	// zones rather than from configuration, so operators can scope the
	// exception to the zone that needs it.
	zoneInsecure []string
}

func newDNSSECValidator(anchorValues, negativeAnchors []string) (*dnssecValidator, error) {
	if len(anchorValues) == 0 {
		anchorValues = []string{trustanchor.DefaultRootKSK2017, trustanchor.DefaultRootKSK2024}
	}
	anchors := make(map[string][]dns.RR)
	for _, value := range anchorValues {
		record, err := parseRuntimeTrustAnchor(value)
		if err != nil {
			return nil, err
		}
		owner := normalizeFQDN(record.Header().Name)
		anchors[owner] = append(anchors[owner], record)
	}
	return &dnssecValidator{
		anchors: anchors, negativeAnchors: append([]string(nil), negativeAnchors...),
		now: time.Now, zones: make(map[string]validatedZone), deletedTrustPoints: make(map[string]struct{}),
	}, nil
}

func parseRuntimeTrustAnchor(value string) (dns.RR, error) {
	fields := strings.Fields(value)
	if len(fields) < 5 {
		return nil, errors.New("DNSSEC trust anchor must be an owner followed by DS or DNSKEY data")
	}
	owner := dns.Fqdn(strings.ToLower(fields[0]))
	recordType := strings.ToUpper(fields[1])
	if recordType != "DS" && recordType != "DNSKEY" {
		return nil, errors.New("DNSSEC trust anchor must contain a DS or DNSKEY record")
	}
	record, err := dns.NewRR(fmt.Sprintf("%s 0 IN %s", owner, strings.Join(fields[1:], " ")))
	if err != nil {
		return nil, fmt.Errorf("parse DNSSEC trust anchor: %w", err)
	}
	return record, nil
}

func (validator *dnssecValidator) replaceManagedTrustPoint(owner string, values []string, deleted bool) {
	owner = normalizeFQDN(owner)
	records := make([]dns.RR, 0, len(values))
	for _, value := range values {
		record, err := parseRuntimeTrustAnchor(value)
		if err != nil || normalizeFQDN(record.Header().Name) != owner {
			return
		}
		records = append(records, record)
	}
	validator.mu.Lock()
	if len(records) == 0 {
		delete(validator.anchors, owner)
	} else {
		validator.anchors[owner] = records
	}
	if deleted {
		validator.deletedTrustPoints[owner] = struct{}{}
	} else {
		delete(validator.deletedTrustPoints, owner)
	}
	validator.zones = make(map[string]validatedZone)
	validator.mu.Unlock()
}

// managedTrustPointEqual reports whether the trust point already holds exactly
// these anchors. RFC 5011 refreshes republish the active set on every poll, so
// without this check an unchanged refresh would rebuild the runtime and throw
// away the response cache built under it.
func (validator *dnssecValidator) managedTrustPointEqual(owner string, values []string, deleted bool) bool {
	owner = normalizeFQDN(owner)
	candidate := make([]string, 0, len(values))
	for _, value := range values {
		record, err := parseRuntimeTrustAnchor(value)
		if err != nil || normalizeFQDN(record.Header().Name) != owner {
			return false
		}
		candidate = append(candidate, record.String())
	}
	slices.Sort(candidate)
	validator.mu.RLock()
	defer validator.mu.RUnlock()
	if _, marked := validator.deletedTrustPoints[owner]; marked != deleted {
		return false
	}
	current := make([]string, 0, len(validator.anchors[owner]))
	for _, record := range validator.anchors[owner] {
		current = append(current, record.String())
	}
	slices.Sort(current)
	return slices.Equal(candidate, current)
}

func (validator *dnssecValidator) trustAnchors(owner string) []dns.RR {
	validator.mu.RLock()
	records := append([]dns.RR(nil), validator.anchors[normalizeFQDN(owner)]...)
	validator.mu.RUnlock()
	return records
}

func (validator *dnssecValidator) deletedTrustPointFor(name string) bool {
	name = normalizeFQDN(name)
	validator.mu.RLock()
	defer validator.mu.RUnlock()
	for owner := range validator.deletedTrustPoints {
		if dns.IsSubDomain(owner, name) {
			return true
		}
	}
	return false
}

func (validator *dnssecValidator) validate(
	ctx context.Context,
	response *dns.Msg,
	question dns.Question,
	query dnssecQuery,
) (validationState, error) {
	// Trust anchors, and the DS and DNSKEY records that extend them, exist
	// only in class IN (RFC 4033 §5, RFC 4035 §4.3). An answer in any other
	// class, such as CHAOS for whoami.cloudflare or id.server, has no chain of
	// trust to check, so it is Indeterminate (RFC 4035 §4.3 and §5): passed
	// through without AD. Walking the IN tree instead would call it bogus
	// whenever the same name happens to sit under a signed IN zone.
	if question.Qclass != dns.ClassINET {
		return validationIndeterminate, nil
	}
	ctx = withSignatureBudget(ctx)
	qname := normalizeFQDN(question.Name)
	if validator.validationExempt(qname) {
		return validationInsecure, nil
	}
	if response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError {
		return validationIndeterminate, nil
	}

	rrsets, signatures := validationRRSets(response)
	if len(rrsets) == 0 {
		// An empty answer, such as a NODATA with no SOA, has nothing to
		// verify. That's fine from an unsigned zone, and bogus from a signed
		// one, which has to prove the denial.
		state, err := validator.unsignedNameState(ctx, qname, query, false)
		if err != nil {
			return validationBogus, err
		}
		if state == validationInsecure {
			return validationInsecure, nil
		}
		return validationBogus, errors.New("DNSSEC response contains no data or denial records")
	}
	chain, terminal, err := questionChain(response.Answer, question)
	if err != nil {
		return validationBogus, err
	}
	signers := make(map[validationRRSetKey]string, len(rrsets))
	verified := make(map[validationRRSetKey]*dns.RRSIG, len(rrsets))
	chainInsecure, asideInsecure := false, false
	for key, rrset := range rrsets {
		// A CNAME synthesized from an authenticated DNAME is deliberately
		// unsigned. The covering DNAME RRset is validated independently below.
		if key.recordType == dns.TypeCNAME && len(signatures[key]) == 0 && synthesizedFromDNAME(rrset, response.Answer) {
			continue
		}
		state, signature, err := validator.validateRRSet(ctx, rrset, signatures[key], query)
		if err != nil {
			return validationBogus, err
		}
		switch {
		case state == validationSecure:
			signers[key] = normalizeFQDN(signature.SignerName)
			verified[key] = signature
		case state == validationInsecure && slices.Contains(chain, key.owner):
			chainInsecure = true
		case state == validationInsecure:
			asideInsecure = true
		}
	}
	// A name on the answer's alias chain that sits in an unsigned zone makes
	// the whole answer insecure. The signed part still has to be what its zone
	// really holds: a wildcard CNAME replayed over a name that exists, pointing
	// into an unsigned zone, would otherwise pass as merely insecure. An opt-out
	// proof lowers the answer to insecure, but cannot skip checking the rest of
	// the response's proofs.
	optOut := false
	if err := validateWildcardExpansions(response, signers, verified); errors.Is(err, errOptOutDenial) {
		optOut = true
	} else if err != nil {
		return validationBogus, err
	}
	if chainInsecure {
		return validationInsecure, nil
	}
	// An unsigned record beside the answer, such as an NXDOMAIN's SOA, only
	// shows that its own zone is unsigned. The answer is insecure only when the
	// name it answers is too. Otherwise one unsigned SOA from any zone could
	// stand in for a signed zone's denial.
	if asideInsecure {
		state, err := validator.unsignedNameState(ctx, terminal, query, false)
		if err != nil {
			return validationBogus, err
		}
		if state == validationInsecure {
			return validationInsecure, nil
		}
	}
	if err := validateResponseProof(response, question, signers, verified); err != nil {
		if errors.Is(err, errOptOutDenial) {
			return validationInsecure, nil
		}
		return validationBogus, err
	}
	if optOut {
		return validationInsecure, nil
	}
	return validationSecure, nil
}

type validationRRSetKey struct {
	owner      string
	recordType uint16
	class      uint16
}

func validationRRSets(message *dns.Msg) (map[validationRRSetKey][]dns.RR, map[validationRRSetKey][]*dns.RRSIG) {
	rrsets := make(map[validationRRSetKey][]dns.RR)
	signatures := make(map[validationRRSetKey][]*dns.RRSIG)
	collect := func(records []dns.RR) {
		for _, record := range records {
			header := record.Header()
			if signature, ok := record.(*dns.RRSIG); ok {
				key := validationRRSetKey{owner: normalizeFQDN(header.Name), recordType: signature.TypeCovered, class: header.Class}
				signatures[key] = append(signatures[key], signature)
				continue
			}
			if header.Rrtype == dns.TypeOPT || header.Rrtype == dns.TypeTSIG {
				continue
			}
			key := validationRRSetKey{owner: normalizeFQDN(header.Name), recordType: header.Rrtype, class: header.Class}
			rrsets[key] = append(rrsets[key], record)
		}
	}
	collect(message.Answer)
	collect(message.Ns)
	return rrsets, signatures
}

func (validator *dnssecValidator) validateRRSet(
	ctx context.Context,
	rrset []dns.RR,
	signatures []*dns.RRSIG,
	query dnssecQuery,
) (validationState, *dns.RRSIG, error) {
	if len(signatures) == 0 {
		state, err := validator.unsignedNameState(ctx, rrset[0].Header().Name, query, rrset[0].Header().Rrtype == dns.TypeCNAME)
		if err != nil {
			return validationBogus, nil, err
		}
		if state == validationSecure {
			return validationBogus, nil, fmt.Errorf("missing RRSIG for %s %s", rrset[0].Header().Name, dns.TypeToString[rrset[0].Header().Rrtype])
		}
		return state, nil, nil
	}
	owner := rrset[0].Header().Name
	var failures []error
	checks := 0
signatures:
	for _, signature := range signatures {
		// RFC 4035 section 5.3.1: an RRSIG's signer name must be the zone that
		// holds the RRset, i.e. equal to or an ancestor of the owner. Verify
		// enforces this, but the insecure short-circuit below runs before it, so
		// an RRSIG grouped by owner with an out-of-bailiwick signer could
		// otherwise downgrade a signed name to insecure by pointing at an
		// unsigned zone. Reject those signers before their zone state is trusted.
		if !dns.IsSubDomain(signature.SignerName, owner) {
			failures = append(failures, fmt.Errorf("RRSIG signer %s is not in bailiwick of %s", signature.SignerName, owner))
			continue
		}
		zone, err := validator.zoneKeys(ctx, signature.SignerName, query)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if zone.state == validationInsecure {
			return validationInsecure, nil, nil
		}
		if !signature.ValidityPeriod(validator.now()) {
			failures = append(failures, fmt.Errorf("RRSIG for %s is outside its validity period", rrset[0].Header().Name))
			continue
		}
		for _, key := range zone.keys {
			if key.KeyTag() != signature.KeyTag || key.Algorithm != signature.Algorithm {
				continue
			}
			if checks++; checks > maximumRRSetSignatureChecks || !spendSignatureCheck(ctx) {
				failures = append(failures, errSignatureBudget)
				break signatures
			}
			if err := verifyRRSIG(signature, key, rrset); err == nil {
				return validationSecure, signature, nil
			} else {
				failures = append(failures, err)
			}
		}
	}
	if len(failures) == 0 {
		failures = append(failures, errors.New("no DNSKEY matches an RRSIG key tag and algorithm"))
	}
	return validationBogus, nil, fmt.Errorf("validate %s %s: %w", rrset[0].Header().Name, dns.TypeToString[rrset[0].Header().Rrtype], errors.Join(failures...))
}

func (validator *dnssecValidator) zoneKeys(ctx context.Context, zoneName string, query dnssecQuery) (validatedZone, error) {
	zoneName = normalizeFQDN(zoneName)
	if validator.validationExempt(zoneName) {
		return validatedZone{state: validationInsecure}, nil
	}
	if validator.deletedTrustPointFor(zoneName) {
		return validatedZone{state: validationInsecure}, nil
	}
	if cached, found := validator.cachedZone(zoneName); found {
		return cached, nil
	}
	if anchors := validator.trustAnchors(zoneName); len(anchors) > 0 {
		if anchors = supportedAnchors(anchors); len(anchors) == 0 {
			// Configured anchors that name only algorithms this validator
			// does not follow make their zone insecure. Nothing is fetched,
			// so there is nothing to cache.
			return validatedZone{state: validationInsecure}, nil
		}
		zone, err := validator.fetchAnchoredZone(ctx, zoneName, anchors, query)
		if err == nil {
			validator.cacheZone(zoneName, zone)
		}
		return zone, err
	}

	dsResponse, err := query(ctx, zoneName, dns.TypeDS)
	if err != nil {
		return validatedZone{}, fmt.Errorf("fetch DS for %s: %w", zoneName, err)
	}
	dsRRSet, dsSignatures := findRRSet(dsResponse.Answer, zoneName, dns.TypeDS)
	if len(dsRRSet) > 0 {
		parentName, err := signerForDelegation(zoneName, dsSignatures)
		if err != nil {
			return validatedZone{}, err
		}
		parent, err := validator.zoneKeys(ctx, parentName, query)
		if err != nil {
			return validatedZone{}, err
		}
		if parent.state == validationInsecure {
			zone := validatedZone{state: validationInsecure, expiresAt: validator.cacheExpiration(dsResponse)}
			validator.cacheZone(zoneName, zone)
			return zone, nil
		}
		if err := validator.verifyWithKeys(ctx, dsRRSet, dsSignatures, parent.keys); err != nil {
			return validatedZone{}, fmt.Errorf("validate DS for %s: %w", zoneName, err)
		}
		if len(supportedDS(dsRecords(dsRRSet))) == 0 {
			// An authenticated DS set that names only algorithms or digests
			// this validator does not follow makes the zone insecure.
			zone := validatedZone{state: validationInsecure, expiresAt: validator.cacheExpiration(dsResponse)}
			validator.cacheZone(zoneName, zone)
			return zone, nil
		}
		zone, err := validator.fetchDelegatedZone(ctx, zoneName, dsRRSet, query)
		if err == nil {
			zone.expiresAt = minTime(zone.expiresAt, validator.cacheExpiration(dsResponse))
			validator.cacheZone(zoneName, zone)
		}
		return zone, err
	}

	parentName, err := denialSigner(dsResponse)
	if err == nil && (parentName == zoneName || !dns.IsSubDomain(parentName, zoneName)) {
		// A DS denial comes from the zone above. Any other signer could
		// claim an unsigned zone of its own, or this one, which would loop.
		return validatedZone{}, fmt.Errorf("DS denial for %s is signed by %s, which is not above it", zoneName, parentName)
	}
	if err != nil {
		// Names below an insecure delegation carry no DNSSEC records, so a
		// resolver that already proved the ancestor unsigned answers the DS
		// query with a bare SOA. Climb to the parent before calling that a
		// failure: an insecure parent makes every zone under it insecure too.
		return validator.inheritedInsecureZone(ctx, zoneName, dsResponse, query, err)
	}
	parent, err := validator.zoneKeys(ctx, parentName, query)
	if err != nil {
		return validatedZone{}, err
	}
	if parent.state == validationInsecure {
		zone := validatedZone{state: validationInsecure, expiresAt: validator.cacheExpiration(dsResponse)}
		validator.cacheZone(zoneName, zone)
		return zone, nil
	}
	if err := validator.verifyDenialRRsets(ctx, dsResponse, parent.keys); err != nil {
		return validatedZone{}, fmt.Errorf("validate DS denial for %s: %w", zoneName, err)
	}
	if !provesInsecureDelegation(dsResponse.Ns, zoneName) {
		return validatedZone{}, fmt.Errorf("%s has no authenticated delegation: %w", zoneName, errNotZoneCut)
	}
	zone := validatedZone{state: validationInsecure, expiresAt: validator.cacheExpiration(dsResponse)}
	validator.cacheZone(zoneName, zone)
	return zone, nil
}

// inheritedInsecureZone resolves a DS denial that carries no proof of its own by
// asking whether the parent zone is insecure. Only a parent that reaches
// validationInsecure through an authenticated chain lets the child inherit that
// state, so a stripped denial under a signed parent still fails as denialErr.
func (validator *dnssecValidator) inheritedInsecureZone(
	ctx context.Context,
	zoneName string,
	dsResponse *dns.Msg,
	query dnssecQuery,
	denialErr error,
) (validatedZone, error) {
	failure := fmt.Errorf("find authenticated DS denial for %s: %w", zoneName, denialErr)
	if zoneName == "." {
		return validatedZone{}, failure
	}
	parent, err := validator.zoneKeys(ctx, parentFQDN(zoneName), query)
	if err != nil {
		return validatedZone{}, failure
	}
	if parent.state != validationInsecure {
		return validatedZone{}, failure
	}
	zone := validatedZone{
		state:     validationInsecure,
		expiresAt: minTime(parent.expiresAt, validator.cacheExpiration(dsResponse)),
	}
	validator.cacheZone(zoneName, zone)
	return zone, nil
}

func (validator *dnssecValidator) fetchAnchoredZone(
	ctx context.Context,
	zoneName string,
	anchors []dns.RR,
	query dnssecQuery,
) (validatedZone, error) {
	response, err := query(ctx, zoneName, dns.TypeDNSKEY)
	if err != nil {
		return validatedZone{}, fmt.Errorf("fetch anchored DNSKEY for %s: %w", zoneName, err)
	}
	rrset, signatures := findRRSet(response.Answer, zoneName, dns.TypeDNSKEY)
	keys := dnsKeys(rrset)
	trusted := matchingAnchorKeys(keys, anchors)
	if len(trusted) == 0 {
		return validatedZone{}, fmt.Errorf("DNSKEY for %s does not match a trust anchor", zoneName)
	}
	if err := validator.verifyWithKeys(ctx, rrset, signatures, trusted); err != nil {
		return validatedZone{}, fmt.Errorf("validate anchored DNSKEY for %s: %w", zoneName, err)
	}
	return validatedZone{state: validationSecure, keys: supportedKeys(keys), expiresAt: validator.cacheExpiration(response)}, nil
}

func (validator *dnssecValidator) fetchDelegatedZone(
	ctx context.Context,
	zoneName string,
	dsRRSet []dns.RR,
	query dnssecQuery,
) (validatedZone, error) {
	response, err := query(ctx, zoneName, dns.TypeDNSKEY)
	if err != nil {
		return validatedZone{}, fmt.Errorf("fetch DNSKEY for %s: %w", zoneName, err)
	}
	rrset, signatures := findRRSet(response.Answer, zoneName, dns.TypeDNSKEY)
	keys := dnsKeys(rrset)
	trusted := matchingDSKeys(keys, preferredDS(supportedDS(dsRecords(dsRRSet))))
	if len(trusted) == 0 {
		return validatedZone{}, fmt.Errorf("DNSKEY for %s does not match its DS RRset", zoneName)
	}
	if err := validator.verifyWithKeys(ctx, rrset, signatures, trusted); err != nil {
		return validatedZone{}, fmt.Errorf("validate DNSKEY for %s: %w", zoneName, err)
	}
	return validatedZone{state: validationSecure, keys: supportedKeys(keys), expiresAt: validator.cacheExpiration(response)}, nil
}

func (validator *dnssecValidator) verifyWithKeys(ctx context.Context, rrset []dns.RR, signatures []*dns.RRSIG, keys []*dns.DNSKEY) error {
	if len(rrset) == 0 {
		return errors.New("RRset is empty")
	}
	if len(signatures) == 0 {
		return errors.New("RRSIG is missing")
	}
	var failures []error
	checks := 0
	for _, signature := range signatures {
		if !signature.ValidityPeriod(validator.now()) {
			failures = append(failures, errors.New("RRSIG is outside its validity period"))
			continue
		}
		for _, key := range keys {
			if key.KeyTag() != signature.KeyTag || key.Algorithm != signature.Algorithm {
				continue
			}
			if checks++; checks > maximumRRSetSignatureChecks || !spendSignatureCheck(ctx) {
				return errors.Join(append(failures, errSignatureBudget)...)
			}
			if err := verifyRRSIG(signature, key, rrset); err == nil {
				return nil
			} else {
				failures = append(failures, err)
			}
		}
	}
	if len(failures) == 0 {
		return errors.New("no DNSKEY matches an RRSIG key tag and algorithm")
	}
	return errors.Join(failures...)
}

func (validator *dnssecValidator) verifyDenialRRsets(ctx context.Context, response *dns.Msg, keys []*dns.DNSKEY) error {
	rrsets, signatures := validationRRSets(&dns.Msg{Ns: response.Ns})
	validated := 0
	for key, rrset := range rrsets {
		if key.recordType != dns.TypeNSEC && key.recordType != dns.TypeNSEC3 && key.recordType != dns.TypeSOA {
			continue
		}
		if err := validator.verifyWithKeys(ctx, rrset, signatures[key], keys); err != nil {
			return err
		}
		validated++
	}
	if validated == 0 {
		return errors.New("denial response contains no signed SOA, NSEC, or NSEC3 RRset")
	}
	return nil
}

// errNotZoneCut reports a name that an authenticated denial shows is no
// delegation, only a name inside its parent's zone.
var errNotZoneCut = errors.New("not a zone cut")

// unsignedNameState reports whether an unsigned name sits in an unsigned zone.
// Like BIND, it walks down from the closest trust anchor and asks for the DS
// record at each label. A signed proof that a delegation has no DS ends the
// chain of trust, and the name is insecure. Reaching the name inside signed
// zones makes it secure, so its missing signature is bogus. aliased says the
// name owns a CNAME.
func (validator *dnssecValidator) unsignedNameState(ctx context.Context, name string, query dnssecQuery, aliased bool) (validationState, error) {
	name = normalizeFQDN(name)
	if validator.validationExempt(name) || validator.cachedInsecureAncestor(name) {
		return validationInsecure, nil
	}
	last := name
	if aliased && name != "." {
		// An alias is never a zone's apex, and a DS query for it would
		// follow the alias, so the walk stops at its parent.
		last = parentFQDN(name)
	}
	// names runs from last up to the root.
	labels := dns.SplitDomainName(last)
	names := make([]string, 0, len(labels)+1)
	for index := range labels {
		names = append(names, strings.Join(labels[index:], ".")+".")
	}
	names = append(names, ".")
	start := len(names) - 1
	for index, candidate := range names {
		if len(validator.trustAnchors(candidate)) > 0 {
			start = index
			break
		}
	}
	for index := start; index >= 0; index-- {
		zone, err := validator.zoneKeys(ctx, names[index], query)
		switch {
		case errors.Is(err, errNotZoneCut):
			continue
		case err != nil:
			return validationBogus, fmt.Errorf("prove %s unsigned: %w", name, err)
		case zone.state == validationInsecure:
			return validationInsecure, nil
		}
	}
	return validationSecure, nil
}

// validationExempt reports whether name is out of reach of DNSSEC validation,
// either because an operator declared it insecure or because it belongs to a
// locally served zone that has no global delegation behind it.
func (validator *dnssecValidator) validationExempt(name string) bool {
	return isLocallyServedZone(name) || validator.hasNegativeTrustAnchor(name)
}

func (validator *dnssecValidator) hasNegativeTrustAnchor(name string) bool {
	name = normalizeFQDN(name)
	for _, anchor := range validator.negativeAnchors {
		anchor = normalizeFQDN(anchor)
		if dns.IsSubDomain(anchor, name) {
			return true
		}
	}
	validator.mu.RLock()
	defer validator.mu.RUnlock()
	for _, anchor := range validator.zoneInsecure {
		if dns.IsSubDomain(anchor, name) {
			return true
		}
	}
	return false
}

// setZoneInsecure replaces the zone-derived negative trust anchors. Cached zone
// keys are discarded when the set changes so a zone that was previously
// validated does not keep its old security state until the entries expire.
func (validator *dnssecValidator) setZoneInsecure(names []string) {
	normalized := make([]string, 0, len(names))
	for _, name := range names {
		normalized = append(normalized, normalizeFQDN(name))
	}
	validator.mu.Lock()
	defer validator.mu.Unlock()
	if slices.Equal(validator.zoneInsecure, normalized) {
		return
	}
	validator.zoneInsecure = normalized
	validator.zones = make(map[string]validatedZone)
}

// withZoneInsecure returns a copy of the validator holding names as its
// zone-derived negative trust anchors, with nothing cached. The receiver is
// left alone because queries running against the active runtime still use it.
func (validator *dnssecValidator) withZoneInsecure(names []string) *dnssecValidator {
	validator.mu.RLock()
	anchors := make(map[string][]dns.RR, len(validator.anchors))
	for owner, records := range validator.anchors {
		anchors[owner] = slices.Clone(records)
	}
	deleted := maps.Clone(validator.deletedTrustPoints)
	if deleted == nil {
		deleted = make(map[string]struct{})
	}
	clone := &dnssecValidator{
		anchors:            anchors,
		deletedTrustPoints: deleted,
		negativeAnchors:    slices.Clone(validator.negativeAnchors),
		now:                validator.now,
		zones:              make(map[string]validatedZone),
	}
	validator.mu.RUnlock()
	clone.setZoneInsecure(names)
	return clone
}

func (validator *dnssecValidator) zoneInsecureDomains() []string {
	validator.mu.RLock()
	defer validator.mu.RUnlock()
	return append([]string(nil), validator.zoneInsecure...)
}

func (validator *dnssecValidator) cachedZone(name string) (validatedZone, bool) {
	validator.mu.RLock()
	zone, found := validator.zones[name]
	validator.mu.RUnlock()
	if !found || !validator.now().Before(zone.expiresAt) {
		return validatedZone{}, false
	}
	return zone, true
}

// cachedInsecureAncestor reports a cached insecure zone at name or above it.
// It looks up each ancestor rather than scanning the cache, so the cost
// follows the name's length and not the number of zones seen.
func (validator *dnssecValidator) cachedInsecureAncestor(name string) bool {
	validator.mu.RLock()
	defer validator.mu.RUnlock()
	now := validator.now()
	for candidate := normalizeFQDN(name); ; candidate = parentFQDN(candidate) {
		if zone, found := validator.zones[candidate]; found && zone.state == validationInsecure && now.Before(zone.expiresAt) {
			return true
		}
		if candidate == "." {
			return false
		}
	}
}

func (validator *dnssecValidator) cacheZone(name string, zone validatedZone) {
	now := validator.now()
	if zone.expiresAt.IsZero() {
		zone.expiresAt = now.Add(5 * time.Minute)
	}
	validator.mu.Lock()
	defer validator.mu.Unlock()
	if _, found := validator.zones[name]; !found && len(validator.zones) >= maximumValidatedZones {
		for owner, cached := range validator.zones {
			if !now.Before(cached.expiresAt) {
				delete(validator.zones, owner)
			}
		}
		// Every entry is still live: drop one rather than grow without
		// bound. A dropped zone is only looked up again.
		for owner := range validator.zones {
			if len(validator.zones) < maximumValidatedZones {
				break
			}
			delete(validator.zones, owner)
		}
	}
	validator.zones[name] = zone
}

func (validator *dnssecValidator) cacheExpiration(response *dns.Msg) time.Time {
	ttl := uint32(300)
	found := false
	for _, section := range [][]dns.RR{response.Answer, response.Ns} {
		for _, record := range section {
			if record.Header().Rrtype == dns.TypeOPT || record.Header().Rrtype == dns.TypeTSIG {
				continue
			}
			if !found || record.Header().Ttl < ttl {
				ttl = record.Header().Ttl
				found = true
			}
		}
	}
	ttl = min(ttl, 3600)
	// A zone's state is only as good as the signatures behind it, the same
	// clamp the response cache applies.
	if remaining, signed := signatureLifetime(response, validator.now()); signed {
		ttl = min(ttl, remaining)
	}
	if ttl == 0 {
		ttl = 1
	}
	return validator.now().Add(time.Duration(ttl) * time.Second)
}

func findRRSet(records []dns.RR, owner string, recordType uint16) ([]dns.RR, []*dns.RRSIG) {
	owner = normalizeFQDN(owner)
	var rrset []dns.RR
	var signatures []*dns.RRSIG
	for _, record := range records {
		if normalizeFQDN(record.Header().Name) != owner {
			continue
		}
		if record.Header().Rrtype == recordType {
			rrset = append(rrset, record)
		} else if signature, ok := record.(*dns.RRSIG); ok && signature.TypeCovered == recordType {
			signatures = append(signatures, signature)
		}
	}
	return rrset, signatures
}

func dnsKeys(records []dns.RR) []*dns.DNSKEY {
	keys := make([]*dns.DNSKEY, 0, len(records))
	for _, record := range records {
		// A revoked key no longer signs for its zone (RFC 5011 section 2.1).
		if key, ok := record.(*dns.DNSKEY); ok && key.Protocol == 3 && key.Flags&dns.ZONE != 0 && key.Flags&dns.REVOKE == 0 {
			keys = append(keys, key)
		}
	}
	return keys
}

func dsRecords(records []dns.RR) []*dns.DS {
	result := make([]*dns.DS, 0, len(records))
	for _, record := range records {
		if typed, ok := record.(*dns.DS); ok {
			result = append(result, typed)
		}
	}
	return result
}

// preferredDS drops SHA-1 DS records when the set also has a SHA-256 or
// SHA-384 one (RFC 4509 section 3), so a forged key that only collides
// under SHA-1 gets nowhere.
func preferredDS(records []*dns.DS) []*dns.DS {
	strong := slices.ContainsFunc(records, func(record *dns.DS) bool {
		return record.DigestType == dns.SHA256 || record.DigestType == dns.SHA384
	})
	if !strong {
		return records
	}
	return slices.DeleteFunc(slices.Clone(records), func(record *dns.DS) bool { return record.DigestType == dns.SHA1 })
}

func matchingAnchorKeys(keys []*dns.DNSKEY, anchors []dns.RR) []*dns.DNSKEY {
	result := make([]*dns.DNSKEY, 0)
	for _, key := range keys {
		for _, anchor := range anchors {
			switch typed := anchor.(type) {
			case *dns.DNSKEY:
				if dns.IsDuplicate(key, typed) {
					result = append(result, key)
				}
			case *dns.DS:
				if keyMatchesDS(key, typed) {
					result = append(result, key)
				}
			}
		}
	}
	return slices.Compact(result)
}

func matchingDSKeys(keys []*dns.DNSKEY, records []*dns.DS) []*dns.DNSKEY {
	result := make([]*dns.DNSKEY, 0)
	for _, key := range keys {
		for _, record := range records {
			if keyMatchesDS(key, record) {
				result = append(result, key)
			}
		}
	}
	return slices.Compact(result)
}

func keyMatchesDS(key *dns.DNSKEY, record *dns.DS) bool {
	if key.KeyTag() != record.KeyTag || key.Algorithm != record.Algorithm {
		return false
	}
	computed := key.ToDS(record.DigestType)
	return computed != nil && strings.EqualFold(computed.Digest, record.Digest)
}

func signerForDelegation(child string, signatures []*dns.RRSIG) (string, error) {
	child = normalizeFQDN(child)
	for _, signature := range signatures {
		signer := normalizeFQDN(signature.SignerName)
		if signer != child && dns.IsSubDomain(signer, child) {
			return signer, nil
		}
	}
	return "", fmt.Errorf("DS RRset for %s has no valid parent signer", child)
}

func denialSigner(response *dns.Msg) (string, error) {
	for _, record := range response.Ns {
		if signature, ok := record.(*dns.RRSIG); ok && (signature.TypeCovered == dns.TypeNSEC || signature.TypeCovered == dns.TypeNSEC3 || signature.TypeCovered == dns.TypeSOA) {
			return normalizeFQDN(signature.SignerName), nil
		}
	}
	return "", errors.New("denial response has no RRSIG signer")
}

func provesInsecureDelegation(records []dns.RR, name string) bool {
	name = normalizeFQDN(name)
	records = boundedNSEC3(records)
	for _, record := range records {
		switch typed := record.(type) {
		case *dns.NSEC:
			if normalizeFQDN(typed.Hdr.Name) == name && hasType(typed.TypeBitMap, dns.TypeNS) && !hasType(typed.TypeBitMap, dns.TypeSOA) && !hasType(typed.TypeBitMap, dns.TypeDS) {
				return true
			}
		case *dns.NSEC3:
			if typed.Match(name) && hasType(typed.TypeBitMap, dns.TypeNS) && !hasType(typed.TypeBitMap, dns.TypeSOA) && !hasType(typed.TypeBitMap, dns.TypeDS) {
				return true
			}
		}
	}
	return provesOptOutDelegation(records, name)
}

// provesOptOutDelegation proves an unsigned delegation hidden by NSEC3 opt-out
// the way RFC 5155 section 8.6 asks: an NSEC3 matching the closest provable
// encloser, and an opt-out NSEC3 covering the next closer name. The covering
// record must not match that name. miekg's Cover counts the owner hash as
// covered, so without that check a signed child's own opt-out NSEC3, the one
// whose bitmap lists its DS, would prove the child unsigned once the DS
// answer was stripped.
func provesOptOutDelegation(records []dns.RR, name string) bool {
	for closest := parentFQDN(name); ; closest = parentFQDN(closest) {
		if hasEncloserNSEC3(records, closest) {
			next := nextCloserFQDN(name, closest)
			return slices.ContainsFunc(records, func(record dns.RR) bool {
				nsec3, ok := record.(*dns.NSEC3)
				return ok && nsec3.Flags&1 != 0 && nsec3.Hash == dns.SHA1 && nsec3.Cover(next) && !nsec3.Match(next)
			})
		}
		if closest == "." {
			return false
		}
	}
}

// boundedNSEC3 drops NSEC3 records that ask for more hash rounds than
// maximumNSEC3Iterations, and every NSEC3 record when there are more than a
// proof could need, so checking a denial stays cheap whatever it holds.
func boundedNSEC3(records []dns.RR) []dns.RR {
	kept := make([]dns.RR, 0, len(records))
	count := 0
	for _, record := range records {
		if nsec3, ok := record.(*dns.NSEC3); ok {
			if nsec3.Iterations > maximumNSEC3Iterations {
				continue
			}
			count++
		}
		kept = append(kept, record)
	}
	if count > maximumDenialNSEC3 {
		return slices.DeleteFunc(kept, func(record dns.RR) bool { return record.Header().Rrtype == dns.TypeNSEC3 })
	}
	return kept
}

// denialProofs returns the authority records that may prove something about
// name, answering a question of recordType. An NSEC or NSEC3 record speaks only
// for the zone that signed it, and a proof is only as good as its weakest
// record, so every record has to come from one zone: the deepest of their
// signers that holds name. Otherwise a zone's wrapping last NSEC, which covers
// every name outside it in canonical order, would deny names in other zones,
// and an ancestor's NSEC3 chain, which covers every hash, could finish a
// child's closest-encloser proof. A DS record lives on the parent side of a
// cut, so the zone at name itself cannot deny one.
func denialProofs(records []dns.RR, signers map[validationRRSetKey]string, name string, recordType uint16) []dns.RR {
	name = normalizeFQDN(name)
	zone, found := "", false
	for _, record := range records {
		signer, ok := denialRecordSigner(record, signers)
		if !ok || signer == "" || !dns.IsSubDomain(signer, name) || (recordType == dns.TypeDS && signer == name) {
			continue
		}
		if !found || dns.CountLabel(signer) > dns.CountLabel(zone) {
			zone, found = signer, true
		}
	}
	if !found {
		return zoneDenialProofs(records, signers, "")
	}
	return zoneDenialProofs(records, signers, zone)
}

// zoneDenialProofs keeps the authority records zone signed, dropping every
// other NSEC and NSEC3 record. An empty zone drops them all.
func zoneDenialProofs(records []dns.RR, signers map[validationRRSetKey]string, zone string) []dns.RR {
	return boundedNSEC3(slices.DeleteFunc(slices.Clone(records), func(record dns.RR) bool {
		signer, ok := denialRecordSigner(record, signers)
		return ok && (zone == "" || signer != zone)
	}))
}

// denialRecordSigner names the zone whose key verified an NSEC or NSEC3
// record, and reports false for any other record.
func denialRecordSigner(record dns.RR, signers map[validationRRSetKey]string) (string, bool) {
	header := record.Header()
	if header.Rrtype != dns.TypeNSEC && header.Rrtype != dns.TypeNSEC3 {
		return "", false
	}
	return signers[validationRRSetKey{owner: normalizeFQDN(header.Name), recordType: header.Rrtype, class: header.Class}], true
}

// errOptOutDenial is a proof that holds only through an opt-out NSEC3
// covering the next closer name. Opt-out leaves unsigned delegations out of
// the chain, so the name may well exist as one: RFC 5155 section 9.2 has the
// answer treated as insecure, not secure, the way Unbound does.
var errOptOutDenial = errors.New("NSEC3 opt-out covers the next closer name")

// validateResponseProof checks the NSEC or NSEC3 proof a secure answer owes.
// signers names the zone whose key verified each RRset, and verified holds the
// exact RRSIG that verified it when called from validate.
func validateResponseProof(
	response *dns.Msg,
	question dns.Question,
	signers map[validationRRSetKey]string,
	verified map[validationRRSetKey]*dns.RRSIG,
) error {
	terminalName, err := terminalQuestionName(response.Answer, question)
	if err != nil {
		return err
	}
	proofs := denialProofs(response.Ns, signers, terminalName, question.Qtype)
	if response.Rcode == dns.RcodeNameError {
		if !provesNameError(proofs, terminalName, false) {
			if provesNameError(proofs, terminalName, true) {
				return errOptOutDenial
			}
			return fmt.Errorf("NSEC/NSEC3 records do not prove NXDOMAIN for %s", terminalName)
		}
		return nil
	}
	if !hasPositiveAnswer(response.Answer, terminalName, question.Qtype) {
		if !provesNoData(proofs, terminalName, question.Qtype, false) {
			if provesNoData(proofs, terminalName, question.Qtype, true) {
				return errOptOutDenial
			}
			return fmt.Errorf("NSEC/NSEC3 records do not prove NODATA for %s %s", terminalName, dns.TypeToString[question.Qtype])
		}
		return nil
	}
	return validateWildcardExpansions(response, signers, verified)
}

// validateWildcardExpansions checks that every answer RRset a wildcard
// synthesized really had no name of its own to answer from. The denial has to
// come from the zone that signed the wildcard: RFC 4035 section 5.3.4 and RFC
// 5155 section 8.8 prove the next closer name absent in that zone, and any
// other zone's chain says nothing about it.
func validateWildcardExpansions(
	response *dns.Msg,
	signers map[validationRRSetKey]string,
	verified map[validationRRSetKey]*dns.RRSIG,
) error {
	optOut := false
	for _, record := range response.Answer {
		signature, ok := record.(*dns.RRSIG)
		if !ok || int(signature.Labels) >= dns.CountLabel(signature.Hdr.Name) {
			continue
		}
		owner := normalizeFQDN(signature.Hdr.Name)
		key := validationRRSetKey{owner: owner, recordType: signature.TypeCovered, class: signature.Hdr.Class}
		signer, isSigned := signers[key]
		if !isSigned {
			// An RRSIG on an RRset no chain verified, such as one an
			// unsigned zone carries anyway, says nothing about wildcards.
			continue
		}
		// Only the RRSIG that actually verified the RRset speaks for its
		// wildcard label count and signer; an extra unverified RRSIG from an
		// ancestor opt-out zone must not downgrade a bogus wildcard replay.
		if verified != nil {
			if verified[key] != signature {
				continue
			}
		} else if signer != normalizeFQDN(signature.SignerName) {
			continue
		}
		closest := suffixDNSLabels(owner, int(signature.Labels))
		proofs := zoneDenialProofs(response.Ns, signers, signer)
		if !provesWildcardExpansion(proofs, owner, closest, false) {
			if provesWildcardExpansion(proofs, owner, closest, true) {
				optOut = true
				continue
			}
			return fmt.Errorf("NSEC/NSEC3 records do not prove wildcard expansion for %s", signature.Hdr.Name)
		}
	}
	if optOut {
		return errOptOutDenial
	}
	return nil
}

func terminalQuestionName(records []dns.RR, question dns.Question) (string, error) {
	_, terminal, err := questionChain(records, question)
	return terminal, err
}

// questionChain follows the CNAMEs in an answer from the question name. It
// returns every name on the way, the question name first, and the last one,
// which the answer's data or denial is about.
func questionChain(records []dns.RR, question dns.Question) ([]string, string, error) {
	name := normalizeFQDN(question.Name)
	chain := []string{name}
	if question.Qtype == dns.TypeCNAME {
		return chain, name, nil
	}
	for range len(records) + 1 {
		advanced := false
		for _, record := range records {
			alias, ok := record.(*dns.CNAME)
			if !ok || normalizeFQDN(alias.Hdr.Name) != name {
				continue
			}
			next := normalizeFQDN(alias.Target)
			if next == name {
				return nil, "", fmt.Errorf("DNSSEC response contains a CNAME loop at %s", name)
			}
			name = next
			chain = append(chain, name)
			advanced = true
			break
		}
		if !advanced {
			return chain, name, nil
		}
	}
	return nil, "", errors.New("DNSSEC response contains a CNAME chain longer than its answer section")
}

func hasPositiveAnswer(records []dns.RR, owner string, recordType uint16) bool {
	owner = normalizeFQDN(owner)
	for _, record := range records {
		header := record.Header()
		if header.Rrtype == dns.TypeRRSIG || header.Rrtype == dns.TypeOPT || normalizeFQDN(header.Name) != owner {
			continue
		}
		if recordType == dns.TypeANY || header.Rrtype == recordType {
			return true
		}
	}
	return false
}

func synthesizedFromDNAME(rrset []dns.RR, answers []dns.RR) bool {
	if len(rrset) != 1 {
		return false
	}
	alias, ok := rrset[0].(*dns.CNAME)
	if !ok {
		return false
	}
	for _, record := range answers {
		delegation, ok := record.(*dns.DNAME)
		if ok && dnameSynthesizes(delegation, alias) {
			return true
		}
	}
	return false
}

func dnameSynthesizes(delegation *dns.DNAME, alias *dns.CNAME) bool {
	owner := normalizeFQDN(delegation.Hdr.Name)
	aliasOwner := normalizeFQDN(alias.Hdr.Name)
	if owner == aliasOwner || !dns.IsSubDomain(owner, aliasOwner) {
		return false
	}
	ownerLabels := dns.SplitDomainName(owner)
	aliasLabels := dns.SplitDomainName(aliasOwner)
	targetLabels := dns.SplitDomainName(normalizeFQDN(delegation.Target))
	prefixLength := len(aliasLabels) - len(ownerLabels)
	if prefixLength <= 0 {
		return false
	}
	expected := dns.Fqdn(strings.Join(append(append([]string(nil), aliasLabels[:prefixLength]...), targetLabels...), "."))
	return normalizeFQDN(alias.Target) == normalizeFQDN(expected)
}

func provesNoData(records []dns.RR, name string, recordType uint16, optOut bool) bool {
	name = normalizeFQDN(name)
	for _, record := range records {
		switch typed := record.(type) {
		case *dns.NSEC:
			if normalizeFQDN(typed.Hdr.Name) == name && lacksType(typed.TypeBitMap, recordType) && speaksForTypesAt(typed.TypeBitMap, recordType) {
				return true
			}
			// An empty non-terminal owns no NSEC. One covering it whose next
			// name sits below it shows it exists with no records at all
			// (RFC 4035 section 3.1.3.2). ARIN's 207.192.in-addr.arpa is one.
			if nsecCovers(typed, name) && nsecProvesNameExists(typed, name) && !nsecDelegatesAbove(typed, name) {
				return true
			}
		case *dns.NSEC3:
			if typed.Match(name) && lacksType(typed.TypeBitMap, recordType) && speaksForTypesAt(typed.TypeBitMap, recordType) {
				return true
			}
		}
	}
	// A DS question alone may rest on an opt-out NSEC3 covering the next closer
	// name (RFC 5155 section 8.6). .com answers for its unsigned names this way.
	if optOut && recordType == dns.TypeDS && provesOptOutDelegation(records, name) {
		return true
	}
	return provesWildcardNoData(records, name, recordType, optOut)
}

// speaksForTypesAt reports whether a denial record whose owner is the name
// asked about can prove recordType absent there. At a zone cut the parent's
// record lists only the delegation, so it says nothing about the child apex's
// own types: it denies DS and nothing else (RFC 4035 section 5.4, RFC 6840
// section 4.1). Without this, .com's NSEC3 for any signed child would prove
// that child's apex has no address.
func speaksForTypesAt(bitmap []uint16, recordType uint16) bool {
	return recordType == dns.TypeDS || !zoneCut(bitmap)
}

// zoneCut reports a parent's record at a delegation: NS without SOA.
func zoneCut(bitmap []uint16) bool {
	return hasType(bitmap, dns.TypeNS) && !hasType(bitmap, dns.TypeSOA)
}

// redirectsBelow reports a record whose owner hands every name below it to
// another zone or another name: a delegation or a DNAME. Such an owner is
// never the closest encloser of a name under it (RFC 5155 section 8.3).
func redirectsBelow(bitmap []uint16) bool {
	return zoneCut(bitmap) || hasType(bitmap, dns.TypeDNAME)
}

// lacksType reports a type bitmap without the type, or a CNAME that would
// answer for it.
func lacksType(bitmap []uint16, recordType uint16) bool {
	return !hasType(bitmap, recordType) && !hasType(bitmap, dns.TypeCNAME)
}

// provesWildcardNoData proves NODATA for a name that doesn't exist itself
// but falls under a wildcard that lacks the type: the next closer name is
// denied and the wildcard at the closest encloser is shown without the type
// (RFC 4035 section 3.1.3.4 for NSEC, RFC 5155 section 7.2.5 for NSEC3).
// WordPress VIP's go-vip.net answers HTTPS queries this way.
func provesWildcardNoData(records []dns.RR, name string, recordType uint16, optOut bool) bool {
	for closest := parentFQDN(name); ; closest = parentFQDN(closest) {
		wildcard := normalizeFQDN("*." + closest)
		if closest == "." {
			wildcard = "*."
		}
		next := nextCloserFQDN(name, closest)
		for _, record := range records {
			switch typed := record.(type) {
			case *dns.NSEC:
				if normalizeFQDN(typed.Hdr.Name) == wildcard && lacksType(typed.TypeBitMap, recordType) && coversNSECName(records, next) {
					return true
				}
			case *dns.NSEC3:
				if typed.Match(wildcard) && lacksType(typed.TypeBitMap, recordType) && hasEncloserNSEC3(records, closest) && coversNSEC3Name(records, next, optOut) {
					return true
				}
			}
		}
		if closest == "." {
			return false
		}
	}
}

func provesNameError(records []dns.RR, name string, optOut bool) bool {
	name = normalizeFQDN(name)
	if provesNSECNameError(records, name) {
		return true
	}
	for closest := name; ; closest = parentFQDN(closest) {
		if hasExactNSEC(records, closest) && !exactNSECDelegatesAbove(records, closest, name) && provesClosestEncloser(records, name, closest, optOut) && coversDenialName(records, "*."+closest, true) {
			return true
		}
		if hasEncloserNSEC3(records, closest) && provesClosestEncloser(records, name, closest, optOut) && coversDenialName(records, "*."+closest, true) {
			return true
		}
		if closest == "." {
			break
		}
	}
	return false
}

// provesNSECNameError proves NXDOMAIN with NSEC the way RFC 4035 section
// 5.4 does: the closest encloser is the longest ancestor of the name that the
// covering NSEC's owner or next name also has, and the wildcard there must be
// covered too. An empty non-terminal owns no NSEC, so this is the only way to
// see one as the closest encloser. ARIN's 192.in-addr.arpa denies
// 254.55.207.192.in-addr.arpa from the empty 207.192.in-addr.arpa.
func provesNSECNameError(records []dns.RR, name string) bool {
	for _, record := range records {
		nsec, ok := record.(*dns.NSEC)
		if !ok || !nsecCovers(nsec, name) || nsecProvesNameExists(nsec, name) || nsecDelegatesAbove(nsec, name) {
			continue
		}
		owner, next := normalizeFQDN(nsec.Hdr.Name), normalizeFQDN(nsec.NextDomain)
		closest := suffixDNSLabels(name, max(dns.CompareDomainName(name, owner), dns.CompareDomainName(name, next)))
		if coversNSECName(records, wildcardFQDN(closest)) {
			return true
		}
	}
	return false
}

// nsecProvesNameExists reports an NSEC whose owner or next name sits below
// name, which makes name an empty non-terminal rather than missing.
func nsecProvesNameExists(nsec *dns.NSEC, name string) bool {
	for _, other := range []string{normalizeFQDN(nsec.Hdr.Name), normalizeFQDN(nsec.NextDomain)} {
		if other != name && dns.IsSubDomain(name, other) {
			return true
		}
	}
	return false
}

// nsecDelegatesAbove reports an NSEC owned by an ancestor of name that is a
// delegation or a DNAME. Names below it belong to another zone or are
// redirected, so its interval proves nothing about them.
func nsecDelegatesAbove(nsec *dns.NSEC, name string) bool {
	owner := normalizeFQDN(nsec.Hdr.Name)
	if owner == name || !dns.IsSubDomain(owner, name) {
		return false
	}
	return redirectsBelow(nsec.TypeBitMap)
}

// exactNSECDelegatesAbove reports a delegation or DNAME NSEC at closest,
// which can't be the closest encloser of a name below it.
func exactNSECDelegatesAbove(records []dns.RR, closest, name string) bool {
	closest = normalizeFQDN(closest)
	return slices.ContainsFunc(records, func(record dns.RR) bool {
		nsec, ok := record.(*dns.NSEC)
		return ok && normalizeFQDN(nsec.Hdr.Name) == closest && nsecDelegatesAbove(nsec, name)
	})
}

func wildcardFQDN(closest string) string {
	if closest = normalizeFQDN(closest); closest == "." {
		return "*."
	}
	return "*." + closest
}

func provesClosestEncloser(records []dns.RR, name, closest string, optOut bool) bool {
	name, closest = normalizeFQDN(name), normalizeFQDN(closest)
	next := nextCloserFQDN(name, closest)
	if hasExactNSEC(records, closest) {
		return coversNSECName(records, next)
	}
	if hasEncloserNSEC3(records, closest) {
		return coversNSEC3Name(records, next, optOut)
	}
	return false
}

// provesWildcardExpansion proves a positive answer synthesized from the
// wildcard at closest. The RRSIG labels field already names the closest
// encloser, so only the next closer name needs denying: RFC 5155 section
// 7.2.6 has the server send just the NSEC3 covering it and section 8.8 has
// the validator check just that, and RFC 4035 sections 3.1.3.3 and 5.3.4 ask
// the same of NSEC. oisd.nl answers big.oisd.nl this way, with one NSEC3 at
// the wildcard's hash.
func provesWildcardExpansion(records []dns.RR, name, closest string, optOut bool) bool {
	return coversDenialName(records, nextCloserFQDN(name, closest), optOut)
}

// coversDenialName reports an NSEC or NSEC3 record covering name. optOut lets
// an opt-out NSEC3 count, which is fine for a wildcard but leaves a next
// closer name possibly an unsigned delegation.
func coversDenialName(records []dns.RR, name string, optOut bool) bool {
	return coversNSECName(records, name) || coversNSEC3Name(records, name, optOut)
}

func hasExactNSEC(records []dns.RR, name string) bool {
	name = normalizeFQDN(name)
	return slices.ContainsFunc(records, func(record dns.RR) bool {
		nsec, ok := record.(*dns.NSEC)
		return ok && normalizeFQDN(nsec.Hdr.Name) == name
	})
}

// hasEncloserNSEC3 reports an NSEC3 record that matches name and can stand as
// the closest encloser of a name below it. A delegation's or a DNAME's
// cannot: .com's NSEC3 for a signed child, joined to any .com NSEC3 that
// covers a hash, would otherwise deny every name in that child.
func hasEncloserNSEC3(records []dns.RR, name string) bool {
	name = normalizeFQDN(name)
	return slices.ContainsFunc(records, func(record dns.RR) bool {
		nsec3, ok := record.(*dns.NSEC3)
		return ok && nsec3.Match(name) && !redirectsBelow(nsec3.TypeBitMap)
	})
}

// coversNSECName reports an NSEC that covers name. One owned by a delegation
// or a DNAME above name covers it in canonical order but speaks for nothing
// below its owner, such as the root's com. NSEC, which covers every name in
// .com.
func coversNSECName(records []dns.RR, name string) bool {
	name = normalizeFQDN(name)
	return slices.ContainsFunc(records, func(record dns.RR) bool {
		nsec, ok := record.(*dns.NSEC)
		// An NSEC whose owner or next name sits below name covers it in
		// canonical order, but shows it is an empty non-terminal that exists.
		return ok && nsecCovers(nsec, name) && !nsecProvesNameExists(nsec, name) && !nsecDelegatesAbove(nsec, name)
	})
}

// coversNSEC3Name reports an NSEC3 record covering name. Unless optOut, one
// with the opt-out flag doesn't count.
func coversNSEC3Name(records []dns.RR, name string, optOut bool) bool {
	name = normalizeFQDN(name)
	return slices.ContainsFunc(records, func(record dns.RR) bool {
		nsec3, ok := record.(*dns.NSEC3)
		// Cover alone counts the owner hash as covered, and an unknown hash
		// algorithm hashes to "", which sorts below every interval. A record
		// that matches the name proves it exists (RFC 5155 section 8.3).
		return ok && nsec3.Hash == dns.SHA1 && nsec3.Cover(name) && !nsec3.Match(name) && (optOut || nsec3.Flags&1 == 0)
	})
}

func nsecCovers(record *dns.NSEC, name string) bool {
	owner := normalizeFQDN(record.Hdr.Name)
	next := normalizeFQDN(record.NextDomain)
	name = normalizeFQDN(name)
	if owner == name {
		return false
	}
	ownerNext := compareCanonicalNames(owner, next)
	if ownerNext < 0 {
		return compareCanonicalNames(owner, name) < 0 && compareCanonicalNames(name, next) < 0
	}
	return compareCanonicalNames(owner, name) < 0 || compareCanonicalNames(name, next) < 0
}

func compareCanonicalNames(left, right string) int {
	leftLabels := dns.SplitDomainName(strings.ToLower(left))
	rightLabels := dns.SplitDomainName(strings.ToLower(right))
	for leftIndex, rightIndex := len(leftLabels)-1, len(rightLabels)-1; leftIndex >= 0 && rightIndex >= 0; leftIndex, rightIndex = leftIndex-1, rightIndex-1 {
		if compared := strings.Compare(leftLabels[leftIndex], rightLabels[rightIndex]); compared != 0 {
			return compared
		}
	}
	return len(leftLabels) - len(rightLabels)
}

func suffixDNSLabels(name string, count int) string {
	labels := dns.SplitDomainName(name)
	if count <= 0 {
		return "."
	}
	if count > len(labels) {
		count = len(labels)
	}
	return dns.Fqdn(strings.Join(labels[len(labels)-count:], "."))
}

func nextCloserFQDN(name, closest string) string {
	name, closest = normalizeFQDN(name), normalizeFQDN(closest)
	for name != closest {
		parent := parentFQDN(name)
		if parent == closest {
			return name
		}
		name = parent
	}
	return name
}

func parentFQDN(name string) string {
	labels := dns.SplitDomainName(name)
	if len(labels) <= 1 {
		return "."
	}
	return dns.Fqdn(strings.Join(labels[1:], "."))
}

func normalizeFQDN(name string) string {
	return strings.ToLower(dns.Fqdn(strings.TrimSpace(name)))
}

func hasType(types []uint16, recordType uint16) bool {
	return slices.Contains(types, recordType)
}

func minTime(left, right time.Time) time.Time {
	if left.IsZero() || (!right.IsZero() && right.Before(left)) {
		return right
	}
	return left
}
