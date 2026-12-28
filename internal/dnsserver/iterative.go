package dnsserver

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	maximumIterativeDepth   = 24
	maximumIterativeQueries = 96
	// maximumNameServerLookups caps the name-server address lookups one
	// question may start, nested ones included. The query budget alone does
	// not bound them: lookups that wait on a question already in flight spend
	// nothing, so a tangle of zones that name each other's servers could start
	// lookups without end while sending almost nothing.
	maximumNameServerLookups = 32
	// The bounds on how long a name found inside a zone is remembered.
	defaultNoCutTTL = 300
	minimumNoCutTTL = 30
	maximumNoCutTTL = 3600
	// Delegations and name-server addresses are held no longer than a day even
	// when the zone claims more, so a stale nameset cannot outlive a renumbering.
	maximumDelegationTTL = uint32(24 * 60 * 60)
)

// The IPv4 addresses in the IANA root hints change very rarely. Operators can
// override this seed list with resolver.root_hints without rebuilding Sable.
var defaultRootHints = []string{
	"198.41.0.4:53", "170.247.170.2:53", "192.33.4.12:53", "199.7.91.13:53",
	"192.203.230.10:53", "192.5.5.241:53", "192.112.36.4:53", "198.97.190.53:53",
	"192.36.148.17:53", "192.58.128.30:53", "193.0.14.129:53", "199.7.83.42:53",
	"202.12.27.33:53",
}

// iterativeBudget caps the queries one lookup may send. Name-server addresses
// are found in parallel, so it is shared between goroutines.
type iterativeBudget struct {
	mu        sync.Mutex
	remaining int
	// lookups counts the name servers whose addresses this lookup has gone
	// looking for, up to maximumNameServerLookups.
	lookups int
	// shared holds the questions in flight once the lookup has gone
	// parallel. The A and AAAA lookups of one name server walk the same
	// zones, and each question they share is asked once.
	shared map[sharedExchangeKey]*sharedExchange
}

type sharedExchangeKey struct {
	name       string
	recordType uint16
	server     string
}

// sharedExchange is one question to a zone's servers that several parts of a
// lookup are waiting on.
type sharedExchange struct {
	key      sharedExchangeKey
	done     chan struct{}
	waiters  int
	response *dns.Msg
	err      error
}

// goParallel makes the lookup's questions shared from here on.
func (budget *iterativeBudget) goParallel() {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if budget.shared == nil {
		budget.shared = make(map[sharedExchangeKey]*sharedExchange)
	}
}

// join returns the exchange in flight for a question to servers, and whether
// the caller is the one to send it. It returns nothing until the lookup goes
// parallel.
func (budget *iterativeBudget) join(request *dns.Msg, servers []string) (*sharedExchange, bool) {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if budget.shared == nil {
		return nil, false
	}
	key := sharedExchangeKey{name: normalizeName(request.Question[0].Name), recordType: request.Question[0].Qtype, server: servers[0]}
	if call, found := budget.shared[key]; found {
		call.waiters++
		return call, false
	}
	call := &sharedExchange{key: key, done: make(chan struct{})}
	budget.shared[key] = call
	return call, true
}

// settle hands the sender's result to the others waiting on the question.
func (budget *iterativeBudget) settle(call *sharedExchange, response *dns.Msg, err error) {
	budget.mu.Lock()
	delete(budget.shared, call.key)
	if call.waiters > 0 && response != nil {
		// The sender goes on to change its response.
		call.response = response.Copy()
	}
	call.err = err
	budget.mu.Unlock()
	close(call.done)
}

func (call *sharedExchange) wait(ctx context.Context) (*dns.Msg, error) {
	select {
	case <-call.done:
		if call.response == nil {
			return nil, call.err
		}
		return call.response.Copy(), call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// startLookups claims up to wanted name-server lookups and reports how many
// may start.
func (budget *iterativeBudget) startLookups(wanted int) int {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	allowed := min(wanted, maximumNameServerLookups-budget.lookups)
	if allowed <= 0 {
		return 0
	}
	budget.lookups += allowed
	return allowed
}

// nameServerChain is the name servers whose addresses are being looked up on
// the way to the current question, innermost first. Zones that name each
// other's servers, as syntis.net, syntis.com and syntis.fr do, would otherwise
// send the lookup round the circle until the depth limit, starting four more
// lookups at every turn.
type nameServerChain struct {
	name   string
	parent *nameServerChain
}

type nameServerChainKey struct{}

// lookingUpNameServer reports whether name's addresses are already being
// looked up further out in this lookup.
func lookingUpNameServer(ctx context.Context, name string) bool {
	name = normalizeName(name)
	for link, _ := ctx.Value(nameServerChainKey{}).(*nameServerChain); link != nil; link = link.parent {
		if link.name == name {
			return true
		}
	}
	return false
}

func withNameServer(ctx context.Context, name string) context.Context {
	parent, _ := ctx.Value(nameServerChainKey{}).(*nameServerChain)
	return context.WithValue(ctx, nameServerChainKey{}, &nameServerChain{name: normalizeName(name), parent: parent})
}

// take spends one query, reporting false when none are left.
func (budget *iterativeBudget) take() bool {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if budget.remaining <= 0 {
		return false
	}
	budget.remaining--
	return true
}

// addressCache is a small map of name to server addresses with per-entry expiry
// and least-recently-used eviction. It backs both the delegation cache and the
// name-server address cache. Eviction order matters: picking an arbitrary map
// entry, as this used to, could throw away the delegation the resolver was about
// to reuse while keeping one it had not touched in an hour.
type addressCache struct {
	mu       sync.Mutex
	entries  map[string]*list.Element
	recency  list.List
	capacity int
}

type addressEntry struct {
	key       string
	addresses []string
	expiresAt time.Time
}

func newAddressCache(capacity int) *addressCache {
	return &addressCache{entries: make(map[string]*list.Element), capacity: max(capacity, 1)}
}

func (cache *addressCache) get(name string, now time.Time) ([]string, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.lookupLocked(normalizeName(name), now)
}

func (cache *addressCache) lookupLocked(name string, now time.Time) ([]string, bool) {
	element, found := cache.entries[name]
	if !found {
		return nil, false
	}
	entry := element.Value.(*addressEntry)
	if !now.Before(entry.expiresAt) {
		cache.removeLocked(element)
		return nil, false
	}
	cache.recency.MoveToFront(element)
	return slices.Clone(entry.addresses), true
}

func (cache *addressCache) set(name string, addresses []string, ttl uint32, now time.Time) {
	if ttl == 0 || len(addresses) == 0 {
		return
	}
	name = normalizeName(name)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	entry := &addressEntry{key: name, addresses: slices.Clone(addresses), expiresAt: now.Add(time.Duration(ttl) * time.Second)}
	if element, found := cache.entries[name]; found {
		element.Value = entry
		cache.recency.MoveToFront(element)
		return
	}
	cache.entries[name] = cache.recency.PushFront(entry)
	for cache.recency.Len() > cache.capacity {
		cache.removeLocked(cache.recency.Back())
	}
}

func (cache *addressCache) removeLocked(element *list.Element) {
	if element == nil {
		return
	}
	delete(cache.entries, element.Value.(*addressEntry).key)
	cache.recency.Remove(element)
}

// delegationCache maps a zone to the addresses that serve it, and answers for the
// closest enclosing zone it knows so resolution can start below the root.
type delegationCache struct{ *addressCache }

func newDelegationCache(capacity int) *delegationCache {
	return &delegationCache{addressCache: newAddressCache(capacity)}
}

func (cache *delegationCache) get(name string, now time.Time) (string, []string, bool) {
	name = normalizeName(name)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for current := name; current != ""; {
		if servers, found := cache.lookupLocked(current, now); found {
			return current, servers, true
		}
		separator := strings.IndexByte(current, '.')
		if separator < 0 {
			break
		}
		current = current[separator+1:]
	}
	return "", nil, false
}

func (cache *delegationCache) set(zone string, servers []string, ttl uint32, now time.Time) {
	cache.addressCache.set(zone, servers, ttl, now)
}

// zoneCutCache remembers names QNAME minimization found inside a zone rather
// than delegated from it, keyed by the name and holding the zone. A later
// lookup below such a name starts its minimization past it instead of asking
// the zone's servers the same question again, which matters most for long
// alias chains and for DNSSEC validation, which walks the same names again.
type zoneCutCache struct{ *addressCache }

func newZoneCutCache(capacity int) *zoneCutCache {
	return &zoneCutCache{addressCache: newAddressCache(capacity)}
}

// record notes that name sits inside zone, with no delegation of its own.
func (cache *zoneCutCache) record(name, zone string, ttl uint32, now time.Time) {
	cache.set(name, []string{dns.Fqdn(zone)}, ttl, now)
}

// walked returns the deepest name at or above name known to sit inside zone,
// or nothing when no such name is known.
func (cache *zoneCutCache) walked(name, zone string, now time.Time) string {
	zone = dns.Fqdn(zone)
	name = normalizeName(name)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for current := name; current != ""; {
		if dns.Fqdn(current) == zone {
			break
		}
		if recorded, found := cache.lookupLocked(current, now); found && len(recorded) == 1 && recorded[0] == zone {
			return dns.Fqdn(current)
		}
		separator := strings.IndexByte(current, '.')
		if separator < 0 {
			break
		}
		current = current[separator+1:]
	}
	return ""
}

// noCutTTL is how long a name found inside a zone is remembered: the zone's
// negative-answer TTL when the response carries its SOA, within bounds.
func noCutTTL(response *dns.Msg) uint32 {
	ttl := uint32(defaultNoCutTTL)
	for _, record := range response.Ns {
		if soa, ok := record.(*dns.SOA); ok {
			ttl = min(soa.Hdr.Ttl, soa.Minttl)
		}
	}
	return min(max(ttl, minimumNoCutTTL), maximumNoCutTTL)
}

func normalizeRootHints(configured []string) ([]string, error) {
	if len(configured) == 0 {
		return append([]string(nil), defaultRootHints...), nil
	}
	result := make([]string, 0, len(configured))
	for _, raw := range configured {
		host, port, err := net.SplitHostPort(strings.TrimSpace(raw))
		if err != nil || port == "" {
			return nil, fmt.Errorf("root hint %q must be an IP address with a port", raw)
		}
		address, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil || address.Zone() != "" {
			return nil, fmt.Errorf("root hint %q must use an IPv4 or IPv6 address", raw)
		}
		result = append(result, net.JoinHostPort(address.String(), port))
	}
	return slices.Compact(result), nil
}

func (handler *Handler) resolveNetwork(
	ctx context.Context,
	request *dns.Msg,
	runtime *Runtime,
	forwarders forwarderList,
) (*dns.Msg, error) {
	if !forwarders.empty() {
		return handler.exchangeContext(ctx, request, runtime, forwarders)
	}
	if runtime.mode != "recursive" {
		return nil, errors.New("no default forwarders are configured")
	}
	if len(request.Question) != 1 || request.Opcode != dns.OpcodeQuery {
		return nil, errors.New("iterative resolution requires one standard DNS question")
	}
	budget := &iterativeBudget{remaining: maximumIterativeQueries}
	response, err := handler.resolveIterativeQuestion(ctx, request.Question[0], runtime, budget, 0)
	if response == nil {
		return nil, err
	}
	response.Id = request.Id
	response.Question = append(response.Question[:0], request.Question...)
	response.RecursionDesired = request.RecursionDesired
	response.RecursionAvailable = true
	response.Authoritative = false
	return response, err
}

func (handler *Handler) resolveIterativeQuestion(
	ctx context.Context,
	question dns.Question,
	runtime *Runtime,
	budget *iterativeBudget,
	depth int,
) (*dns.Msg, error) {
	if depth > maximumIterativeDepth {
		return nil, errors.New("iterative resolution exceeded the maximum delegation depth")
	}
	walk := iterativeWalk{
		handler: handler, runtime: runtime, budget: budget, depth: depth,
		servers: append([]string(nil), runtime.rootHints...),
		// DS records belong to the parent side of a delegation, even when the
		// child authority was cached by an earlier lookup.
		cacheName: question.Name,
	}
	if question.Qtype == dns.TypeDS {
		walk.cacheName = parentFQDN(question.Name)
	}
	if zone, cachedServers, found := runtime.delegations.get(walk.cacheName, time.Now()); found {
		walk.closestZone, walk.servers = zone, cachedServers
	}
	walk.walked = runtime.walkedNames(walk.cacheName, walk.closestZone)
	// Without minimization every server is asked for the full name, and
	// referrals are followed as they come.
	if runtime.qnameMinimization {
		if err := walk.minimize(ctx, question.Name); err != nil {
			return nil, err
		}
	}
	return walk.answer(ctx, question)
}

// iterativeWalk is one question's descent from the root, or from the closest
// cached delegation, to the servers that answer it.
type iterativeWalk struct {
	handler *Handler
	runtime *Runtime
	budget  *iterativeBudget
	depth   int
	// servers answer for closestZone, the deepest zone reached so far.
	servers     []string
	closestZone string
	cacheName   string
	// walked is the deepest name already known to sit inside closestZone.
	walked string
	// visited holds every zone a referral led to. It is made on the first
	// referral, so an answer from cached servers allocates nothing for it.
	visited map[string]struct{}
}

// minimize queries only successive delegation names until the closest
// authority is reached, so the final owner and record type are withheld from
// parent zones.
func (walk *iterativeWalk) minimize(ctx context.Context, name string) error {
	runtime := walk.runtime
	for _, candidate := range minimizedDelegationNames(name) {
		if walk.closestZone != "" && (candidate == dns.Fqdn(walk.closestZone) || strings.HasSuffix(dns.Fqdn(walk.closestZone), candidate)) {
			continue
		}
		// A name already found inside the closest zone, and every name above
		// it, needs no second look.
		if walk.walked != "" && dns.IsSubDomain(candidate, walk.walked) {
			continue
		}
		response, _, err := walk.ask(ctx, candidate, dns.TypeNS)
		if err != nil {
			return err
		}
		zone, names, referral := referralFrom(response, name)
		// Only a delegation below the servers already reached moves the search
		// on. Some servers, such as Amazon Route 53, list their own zone's name
		// servers beside every answer, including a wildcard CNAME they give for
		// an intermediate name, and that is an answer about this zone, not a
		// referral away from it.
		if !referral || len(response.Answer) > 0 || !belowZone(zone, walk.closestZone) {
			switch {
			case aliasedAt(response, candidate):
				// The zone answers for this name itself, so it answers for
				// the full name too: ask it that now instead of label by label.
				return nil
			case response.Rcode == dns.RcodeSuccess && len(response.Answer) == 0:
				// No delegation here, only more of the same zone.
				runtime.recordWalked(candidate, walk.closestZone, noCutTTL(response))
			case response.Authoritative && apexAt(response, candidate):
				// Some servers, such as qq.com's for captcha.qcloud.com, give
				// a child zone's NS records as their own answer with their
				// zone's NS records as the authority, though the child is
				// served elsewhere. Remembering them as the child's servers
				// would make their next referral to it look like one upward,
				// so ask the full question and let that refer us instead.
				if referral && !inZone(zone, candidate) {
					return nil
				}
				// The servers answer for the zone below themselves, as the
				// uk servers do for co.uk. Remembering that saves asking
				// again for every name under it.
				walk.closestZone = candidate
				runtime.delegations.set(candidate, walk.servers, apexTTL(response, candidate), time.Now())
				walk.walked = runtime.walkedNames(walk.cacheName, walk.closestZone)
			}
			continue
		}
		if err := walk.follow(ctx, response, zone, names); err != nil {
			return err
		}
		walk.walked = runtime.walkedNames(walk.cacheName, walk.closestZone)
	}
	return nil
}

// answer asks the closest servers the full question, following referrals and
// CNAME targets until an authority answers it.
func (walk *iterativeWalk) answer(ctx context.Context, question dns.Question) (*dns.Msg, error) {
	var cnameChain []dns.RR
	current := question
	for hops := 0; hops <= maximumIterativeDepth; hops++ {
		response, bare, err := walk.ask(ctx, current.Name, current.Qtype)
		if err != nil {
			return nil, err
		}
		if target, cname := cnameTarget(response, current); cname != nil && current.Qtype != dns.TypeCNAME && !answerContainsType(response, current.Qtype) {
			// Keep only this alias and its signatures. A server may add the
			// next links of the chain, as Amazon Route 53 does within its own
			// zone, but the target is looked up next and brings them itself,
			// so keeping them here would list them twice.
			alias := aliasRecords(response, current.Name)
			cnameChain = append(cnameChain, alias...)
			targetResponse, resolveErr := walk.handler.resolveIterativeQuestion(ctx, dns.Question{Name: target, Qtype: current.Qtype, Qclass: current.Qclass}, walk.runtime, walk.budget, walk.depth+1)
			if resolveErr != nil {
				return nil, resolveErr
			}
			targetResponse.Answer = append(cnameChain, targetResponse.Answer...)
			targetResponse.Ns = mergeRecords(wildcardProof(response, alias), targetResponse.Ns)
			return targetResponse, nil
		}
		if iterativeTerminal(response) {
			if len(cnameChain) > 0 {
				response.Answer = append(cnameChain, response.Answer...)
			}
			return response, nil
		}
		zone, names, referral := referralFrom(response, current.Name)
		if !referral {
			if bare {
				// Every server for the zone said the name has nothing of this
				// type and named no other servers. That is NODATA without the
				// SOA RFC 2308 asks for, as some GSLBs send for HTTPS queries.
				if len(cnameChain) > 0 {
					response.Answer = append(cnameChain, response.Answer...)
				}
				return response, nil
			}
			return nil, fmt.Errorf("authority returned neither an answer nor a referral for %s", dns.Fqdn(current.Name))
		}
		// A zone's servers can only refer down. A referral to the zone itself
		// or one above it would let them choose the servers for names they
		// have no say over.
		if !belowZone(zone, walk.closestZone) {
			return nil, fmt.Errorf("servers for %s referred %s upward to %s", dns.Fqdn(walk.closestZone), dns.Fqdn(current.Name), dns.Fqdn(zone))
		}
		if err := walk.follow(ctx, response, zone, names); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("iterative resolution exceeded the maximum alias depth")
}

// ask sends a question to the closest servers and keeps only the records
// they speak for. bare reports whether the reply was a bare NODATA as it
// arrived (bareNoData), before scrubbing could empty its authority section:
// a referral above the zone is scrubbed to nothing, and that is no answer.
func (walk *iterativeWalk) ask(ctx context.Context, name string, recordType uint16) (response *dns.Msg, bare bool, err error) {
	response, err = walk.handler.exchangeIterative(ctx, iterativeQuery(name, recordType), walk.servers, walk.closestZone, walk.runtime, walk.budget)
	if err != nil {
		return nil, false, err
	}
	bare = bareNoData(response)
	scrubOutOfBailiwick(response, walk.closestZone)
	return response, bare, nil
}

// follow moves the walk down a referral to zone, refusing a zone it has
// already been referred to.
func (walk *iterativeWalk) follow(ctx context.Context, response *dns.Msg, zone string, names []string) error {
	if _, duplicate := walk.visited[zone]; duplicate {
		return fmt.Errorf("iterative resolution encountered a referral loop at %s", dns.Fqdn(zone))
	}
	if walk.visited == nil {
		walk.visited = make(map[string]struct{})
	}
	walk.visited[zone] = struct{}{}
	servers, err := walk.handler.referralServers(ctx, walk.closestZone, zone, names, response.Extra, walk.runtime, walk.budget, walk.depth+1)
	if err != nil {
		return err
	}
	walk.servers, walk.closestZone = servers, zone
	walk.runtime.delegations.set(zone, servers, referralTTL(response), time.Now())
	return nil
}

// authorityAttemptTimeout is how long an authoritative server is waited on
// before the next server for the zone is asked. Authorities answer in tens of
// milliseconds from almost anywhere, so this is several round trips even on a
// slow path.
const authorityAttemptTimeout = 800 * time.Millisecond

// minimumFairTurn is the least time an authoritative server must have had
// before a failure counts against it.
const minimumFairTurn = 500 * time.Millisecond

func attemptGotFairTurn(ctx context.Context) bool {
	deadline, bounded := ctx.Deadline()
	return !bounded || time.Until(deadline) >= minimumFairTurn
}

// scrubOutOfBailiwick drops the records a zone's servers have no say over, as
// BIND and Unbound do before trusting or validating anything. Some servers
// add them anyway. Network Solutions' answer www.fye.com with a CNAME to
// shops.myshopify.com and an A record of their own for the target, a parking
// page; dropping it leaves the CNAME to be followed to Shopify's servers.
// Comcast's for
// 94.19.96.in-addr.arpa list name servers for 19.96.in-addr.arpa above it,
// and Vultr's for a single address's reverse zone give an SOA for all of
// in-addr.arpa. Neither is signed, while the zones they name are, so the
// answer failed DNSSEC validation over records that weren't part of it.
func scrubOutOfBailiwick(response *dns.Msg, zone string) {
	zone = strings.TrimSuffix(zone, ".")
	if zone == "" {
		// The root speaks for every name.
		return
	}
	outside := func(record dns.RR) bool {
		return record.Header().Rrtype != dns.TypeOPT && !inZone(record.Header().Name, zone)
	}
	response.Answer = slices.DeleteFunc(response.Answer, outside)
	response.Ns = slices.DeleteFunc(response.Ns, outside)
	response.Extra = slices.DeleteFunc(response.Extra, outside)
}

// inZone reports whether name is zone or a name below it, ignoring case and
// any trailing dot. It allocates nothing, unlike dns.IsSubDomain, because it
// runs on every record of every answer from an authority.
func inZone(name, zone string) bool {
	name, zone = strings.TrimSuffix(name, "."), strings.TrimSuffix(zone, ".")
	if zone == "" {
		return true
	}
	cut := len(name) - len(zone)
	if cut < 0 || !strings.EqualFold(name[cut:], zone) {
		return false
	}
	if cut == 0 {
		return true
	}
	if name[cut-1] != '.' {
		return false
	}
	// The dot must end a label rather than sit escaped inside one, as in
	// "a\.fye.com", a single label under com.
	escapes := 0
	for index := cut - 2; index >= 0 && name[index] == '\\'; index-- {
		escapes++
	}
	return escapes%2 == 0
}

// aliasRecords returns the CNAME an answer gives name, with the RRSIGs that
// sign it, and any DNAME above name that the CNAME was synthesized from, with
// its RRSIGs. A validator only accepts a synthesized CNAME next to its signed
// DNAME (RFC 6672 section 5.3.3), so dropping the DNAME made the chased answer
// bogus or left it unprovable.
func aliasRecords(response *dns.Msg, name string) []dns.RR {
	owner := normalizeName(name)
	records := make([]dns.RR, 0, 2)
	for _, record := range response.Answer {
		recordOwner := normalizeName(record.Header().Name)
		switch current := record.(type) {
		case *dns.CNAME:
			if recordOwner == owner {
				records = append(records, record)
			}
		case *dns.DNAME:
			if recordOwner != owner && dns.IsSubDomain(recordOwner, owner) {
				records = append(records, record)
			}
		case *dns.RRSIG:
			switch {
			case current.TypeCovered == dns.TypeCNAME && recordOwner == owner,
				current.TypeCovered == dns.TypeDNAME && recordOwner != owner && dns.IsSubDomain(recordOwner, owner):
				records = append(records, record)
			}
		}
	}
	return records
}

// wildcardProof returns the NSEC and NSEC3 records, with their RRSIGs, from a
// response whose alias a wildcard synthesized. A validator accepts a wildcard
// answer only beside the proof that no closer name exists (RFC 4035 section
// 5.3.4, RFC 5155 section 8.8), and that proof comes in the alias's own
// response, not the target's. Qualtrics' *.siteintercept.qualtrics.com CNAME
// into qprod2.net was called bogus because the chase dropped it.
func wildcardProof(response *dns.Msg, alias []dns.RR) []dns.RR {
	if !slices.ContainsFunc(alias, expandedFromWildcard) {
		return nil
	}
	var proof []dns.RR
	for _, record := range response.Ns {
		switch current := record.(type) {
		case *dns.NSEC, *dns.NSEC3:
			proof = append(proof, record)
		case *dns.RRSIG:
			if current.TypeCovered == dns.TypeNSEC || current.TypeCovered == dns.TypeNSEC3 {
				proof = append(proof, record)
			}
		}
	}
	return proof
}

// expandedFromWildcard reports an RRSIG whose labels field is shorter than its
// owner, which marks the RRset it signs as a wildcard expansion.
func expandedFromWildcard(record dns.RR) bool {
	signature, ok := record.(*dns.RRSIG)
	return ok && int(signature.Labels) < dns.CountLabel(signature.Hdr.Name)
}

// mergeRecords returns first followed by the records of second it doesn't
// already hold. An alias and its target in one zone can share an NSEC3, and a
// record listed twice would make its RRset fail signature verification.
func mergeRecords(first, second []dns.RR) []dns.RR {
	if len(first) == 0 {
		return second
	}
	merged := slices.Clone(first)
	for _, record := range second {
		if !slices.ContainsFunc(merged, func(kept dns.RR) bool { return dns.IsDuplicate(kept, record) }) {
			merged = append(merged, record)
		}
	}
	return merged
}

// apexAt reports an answer that gives name's own NS records, making it a
// zone's apex.
func apexAt(response *dns.Msg, name string) bool {
	for _, record := range response.Answer {
		if nameServer, ok := record.(*dns.NS); ok && normalizeName(nameServer.Hdr.Name) == normalizeName(name) {
			return true
		}
	}
	return false
}

// apexTTL is how long the zone at name may be remembered: its NS records'
// TTL, no longer than a day.
func apexTTL(response *dns.Msg, name string) uint32 {
	ttl := maximumDelegationTTL
	for _, record := range response.Answer {
		if nameServer, ok := record.(*dns.NS); ok && normalizeName(nameServer.Hdr.Name) == normalizeName(name) {
			ttl = min(ttl, nameServer.Hdr.Ttl)
		}
	}
	return ttl
}

// aliasedAt reports an answer that makes name an alias, whether a CNAME the
// zone holds or one a wildcard gave it.
func aliasedAt(response *dns.Msg, name string) bool {
	for _, record := range response.Answer {
		if alias, ok := record.(*dns.CNAME); ok && normalizeName(alias.Hdr.Name) == normalizeName(name) {
			return true
		}
	}
	return false
}

// walkedNames and recordWalked use the zone cut cache when this runtime has
// one.
func (runtime *Runtime) walkedNames(name, zone string) string {
	if runtime.zoneCuts == nil {
		return ""
	}
	return runtime.zoneCuts.walked(name, zone, time.Now())
}

func (runtime *Runtime) recordWalked(name, zone string, ttl uint32) {
	if runtime.zoneCuts != nil {
		runtime.zoneCuts.record(name, zone, ttl, time.Now())
	}
}

// belowZone reports whether zone is strictly inside parent. An empty parent is
// the root.
func belowZone(zone, parent string) bool {
	zone, parent = dns.Fqdn(zone), dns.Fqdn(parent)
	return zone != parent && dns.IsSubDomain(parent, zone)
}

func iterativeQuery(name string, recordType uint16) *dns.Msg {
	message := new(dns.Msg)
	message.SetQuestion(dns.Fqdn(name), recordType)
	message.RecursionDesired = false
	message.CheckingDisabled = true
	message.SetEdns0(1232, true)
	return message
}

func minimizedDelegationNames(name string) []string {
	labels := dns.SplitDomainName(dns.Fqdn(name))
	if len(labels) < 2 {
		return nil
	}
	result := make([]string, 0, len(labels)-1)
	for start := len(labels) - 1; start > 0; start-- {
		result = append(result, strings.Join(labels[start:], ".")+".")
	}
	return result
}

func (handler *Handler) exchangeIterative(
	ctx context.Context,
	request *dns.Msg,
	servers []string,
	zone string,
	runtime *Runtime,
	budget *iterativeBudget,
) (*dns.Msg, error) {
	if len(servers) == 0 {
		return nil, errors.New("delegation contains no reachable name-server addresses")
	}
	call, sender := budget.join(request, servers)
	if call == nil {
		return handler.exchangeAuthorities(ctx, request, servers, zone, runtime, budget)
	}
	if !sender {
		return call.wait(ctx)
	}
	response, err := handler.exchangeAuthorities(ctx, request, servers, zone, runtime, budget)
	budget.settle(call, response, err)
	return response, err
}

// exchangeAuthorities asks zone's servers a question, one after another
// until one answers or refers the question down from zone. A server that
// does neither is lame for zone, and the next is asked; when every server is,
// the last lame reply is returned for the walk to report.
func (handler *Handler) exchangeAuthorities(
	ctx context.Context,
	request *dns.Msg,
	servers []string,
	zone string,
	runtime *Runtime,
	budget *iterativeBudget,
) (*dns.Msg, error) {
	start := handler.upstreamIndex.Add(1) - 1
	// A server that just timed out is asked last for a while, so one that is
	// unreachable from here does not cost every lookup its share of the time.
	ordered := handler.authorityHealth.order(forwardersOf(servers), start)
	var failures []error
	var lame *dns.Msg
	for offset, server := range ordered {
		// Out of time, no server gets a real turn, so none is tried or counted.
		if err := ctx.Err(); err != nil {
			failures = append(failures, fmt.Errorf("ran out of time before asking %s: %w", server, err))
			break
		}
		if !budget.take() {
			return nil, errors.New("iterative resolution exceeded its query budget")
		}
		attemptContext, release := forwarderBudget(ctx, len(servers)-offset)
		fair := attemptGotFairTurn(attemptContext)
		// The zone's other servers are its retries: one that is silent for
		// authorityAttemptTimeout is passed over for the next, rather than
		// asked again at the full retry timeout. Only the last server left
		// gets the configured retries.
		retryTimeout, retries := min(runtime.retryTimeout, authorityAttemptTimeout), 1
		if offset == len(ordered)-1 {
			retryTimeout, retries = runtime.retryTimeout, runtime.retries
		}
		response, err := handler.exchangeWithRetries(attemptContext, request, "udp://"+server, retryTimeout, retries, nil)
		release()
		if err != nil {
			// A server is only held against when it had a fair turn: the
			// lookup's last moments, split many ways, prove nothing about it.
			if ctx.Err() == nil && fair {
				handler.authorityHealth.markUnhealthy(server)
			}
			failures = append(failures, fmt.Errorf("%s: %w", server, err))
			continue
		}
		handler.authorityHealth.markHealthy(server)
		if response.Rcode == dns.RcodeServerFailure || response.Rcode == dns.RcodeRefused {
			failures = append(failures, fmt.Errorf("%s returned %s", server, dns.RcodeToString[response.Rcode]))
			continue
		}
		if lameFor(response, zone) {
			lame = response
			continue
		}
		return response, nil
	}
	if lame != nil {
		return lame, nil
	}
	return nil, fmt.Errorf("all authoritative servers failed: %w", errors.Join(failures...))
}

// lameFor reports whether a reply from one of zone's servers neither answers
// the question nor refers it to a zone below. Such a server is lame for zone:
// it holds the parent but not the zone itself, or a stale copy, and answers
// with a referral back to zone or above it. Names under Azure's
// privatelink.msidentity.com and some GSLB zones get such replies now and
// then while a retry works (sable#724). BIND and Unbound pass over a lame
// server as they would one that failed, and so does this.
func lameFor(response *dns.Msg, zone string) bool {
	if iterativeTerminal(response) || len(response.Question) != 1 {
		return false
	}
	name := response.Question[0].Name
	for _, record := range response.Ns {
		owner := record.Header().Name
		if record.Header().Rrtype == dns.TypeNS && inZone(name, owner) && inZone(owner, zone) && !inZone(zone, owner) {
			return false
		}
	}
	return true
}

func referralFrom(response *dns.Msg, queryName string) (string, []string, bool) {
	queryName = normalizeName(queryName)
	byZone := make(map[string][]string)
	for _, record := range response.Ns {
		nameServer, ok := record.(*dns.NS)
		if !ok {
			continue
		}
		zone := normalizeName(nameServer.Hdr.Name)
		if queryName != zone && !strings.HasSuffix(queryName, "."+zone) {
			continue
		}
		byZone[zone] = append(byZone[zone], normalizeName(nameServer.Ns))
	}
	zone := ""
	for candidate := range byZone {
		if len(candidate) > len(zone) {
			zone = candidate
		}
	}
	if zone == "" {
		return "", nil, false
	}
	return zone, slices.Compact(byZone[zone]), true
}

func referralTTL(response *dns.Msg) uint32 {
	ttl := maximumDelegationTTL
	found := false
	for _, record := range response.Ns {
		if record.Header().Rrtype != dns.TypeNS {
			continue
		}
		found = true
		ttl = min(ttl, record.Header().Ttl)
	}
	if !found {
		return 0
	}
	return ttl
}

func (handler *Handler) referralServers(
	ctx context.Context,
	parentZone string,
	zone string,
	nameServers []string,
	additional []dns.RR,
	runtime *Runtime,
	budget *iterativeBudget,
	depth int,
) ([]string, error) {
	wanted := make(map[string]struct{}, len(nameServers))
	for _, name := range nameServers {
		wanted[name] = struct{}{}
	}
	addresses := make([]string, 0, len(nameServers)*2)
	resolved := make(map[string]bool, len(nameServers))
	for _, record := range additional {
		owner := normalizeName(record.Header().Name)
		// Glue is scoped to the referring parent, which may supply sibling
		// addresses (for example, the root supplies .com servers under .net).
		if _, matches := wanted[owner]; !matches || !dns.IsSubDomain(dns.Fqdn(parentZone), dns.Fqdn(owner)) {
			continue
		}
		if address, ok := addressFromRecord(record); ok {
			addresses = append(addresses, net.JoinHostPort(address.String(), "53"))
			resolved[owner] = true
		}
	}
	if len(addresses) >= 2 {
		return slices.Compact(addresses), nil
	}
	// A name server's own addresses are worth remembering beyond the zone that
	// sent us here: one host commonly serves many delegations, and without this
	// every cold delegation resolves the same host again from the root. Only
	// fully resolved answers are stored. Glue stays confined to the delegation
	// that carried it, because it is unverified data from the parent zone.
	var unresolved []string
	for _, name := range nameServers {
		if resolved[name] {
			continue
		}
		if cached, found := runtime.nameServers.get(name, time.Now()); found {
			addresses = append(addresses, cached...)
			continue
		}
		unresolved = append(unresolved, name)
	}
	// Names outside the parent's zone, as Route 53 and Akamai use, each need
	// a lookup of their own. A few are looked up at once, A and AAAA side by
	// side, so a cold chain waits for the slowest of them rather than for
	// all of them in turn.
	for len(addresses) < 4 && len(unresolved) > 0 {
		batch := unresolved[:min(len(unresolved), parallelNameServerLookups)]
		unresolved = unresolved[len(batch):]
		addresses = append(addresses, handler.resolveNameServerAddresses(ctx, batch, runtime, budget, depth)...)
	}
	addresses = slices.Compact(addresses)
	if len(addresses) == 0 {
		return nil, fmt.Errorf("delegation for %s has no resolvable name servers", dns.Fqdn(zone))
	}
	return addresses, nil
}

// parallelNameServerLookups is how many name servers' addresses are looked
// up at once when a referral carries no usable glue.
const parallelNameServerLookups = 2

// resolveNameServerAddresses looks up the A and AAAA records of names all at
// once, remembers each name's addresses, and returns them in the order of
// names, IPv4 first.
func (handler *Handler) resolveNameServerAddresses(ctx context.Context, names []string, runtime *Runtime, budget *iterativeBudget, depth int) []string {
	// A name server already being looked up further out cannot help: its
	// lookup is what is waiting on this one.
	names = slices.DeleteFunc(slices.Clone(names), func(name string) bool { return lookingUpNameServer(ctx, name) })
	names = names[:budget.startLookups(len(names))]
	if len(names) == 0 {
		return nil
	}
	budget.goParallel()
	recordTypes := []uint16{dns.TypeA, dns.TypeAAAA}
	found := make([][]dns.RR, len(names)*len(recordTypes))
	var wait sync.WaitGroup
	for index := range found {
		name, recordType := names[index/len(recordTypes)], recordTypes[index%len(recordTypes)]
		wait.Go(func() {
			response, err := handler.resolveIterativeQuestion(withNameServer(ctx, name), dns.Question{Name: dns.Fqdn(name), Qtype: recordType, Qclass: dns.ClassINET}, runtime, budget, depth)
			if err == nil {
				found[index] = response.Answer
			}
		})
	}
	wait.Wait()
	var addresses []string
	for nameIndex, name := range names {
		discovered := make([]string, 0, 2)
		ttl := maximumDelegationTTL
		for _, records := range found[nameIndex*len(recordTypes) : (nameIndex+1)*len(recordTypes)] {
			for _, record := range records {
				if address, ok := addressFromRecord(record); ok {
					discovered = append(discovered, net.JoinHostPort(address.String(), "53"))
					ttl = min(ttl, record.Header().Ttl)
				}
			}
		}
		runtime.nameServers.set(name, discovered, ttl, time.Now())
		addresses = append(addresses, discovered...)
	}
	return addresses
}

// addressFromRecord returns the name server address an A or AAAA record
// gives, if it is one Sable will send a query to.
func addressFromRecord(record dns.RR) (netip.Addr, bool) {
	var address netip.Addr
	var ok bool
	switch current := record.(type) {
	case *dns.A:
		address, ok = netip.AddrFromSlice(current.A)
	case *dns.AAAA:
		address, ok = netip.AddrFromSlice(current.AAAA)
	}
	address = address.Unmap()
	return address, ok && nameServerAddressAllowed(address)
}

// nameServerAddressAllowed refuses addresses that a referral or a name
// server's own records must never steer the walk to: this host (loopback,
// unspecified), link-local addresses, which include the 169.254.169.254
// cloud metadata service, and multicast. Any domain owner controls their glue
// and NS addresses, so without this a lookup could make Sable query its own
// services. Private ranges stay allowed: home networks delegate internal
// zones to RFC 1918 name servers, and root hints an operator configures are
// not checked here.
func nameServerAddressAllowed(address netip.Addr) bool {
	return address.IsValid() && !address.IsLoopback() && !address.IsUnspecified() &&
		!address.IsLinkLocalUnicast() && !address.IsLinkLocalMulticast() &&
		!address.IsInterfaceLocalMulticast() && !address.IsMulticast()
}

func cnameTarget(response *dns.Msg, question dns.Question) (string, dns.RR) {
	owner := normalizeName(question.Name)
	for _, record := range response.Answer {
		alias, ok := record.(*dns.CNAME)
		if ok && normalizeName(alias.Hdr.Name) == owner {
			return dns.Fqdn(alias.Target), record
		}
	}
	return "", nil
}

func answerContainsType(response *dns.Msg, recordType uint16) bool {
	for _, record := range response.Answer {
		if record.Header().Rrtype == recordType {
			return true
		}
	}
	return false
}

func iterativeTerminal(response *dns.Msg) bool {
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) > 0 || response.Authoritative {
		return true
	}
	for _, record := range response.Ns {
		if record.Header().Rrtype == dns.TypeSOA {
			return true
		}
	}
	return false
}

// bareNoData reports whether response is an empty NOERROR with nothing in its
// authority section: no SOA to make it a proper NODATA, and no name servers
// to make it a referral, upward or down. exchangeAuthorities has already
// asked the zone's other servers by the time the walk sees it, so it is the
// zone's answer rather than one lame server's.
func bareNoData(response *dns.Msg) bool {
	return response.Rcode == dns.RcodeSuccess && len(response.Answer) == 0 && len(response.Ns) == 0
}

// detachedLookup is a recursive lookup, with its DNSSEC validation, that runs
// to its own deadline apart from the clients waiting on it.
type detachedLookup struct {
	// fetched closes when the network part is done and validation starts;
	// done closes when the result is ready.
	fetched    chan struct{}
	done       chan struct{}
	response   *dns.Msg
	validation validationState
	err        error
	finishedAt time.Time
	// The fields below are guarded by Handler.detachedMu. waiting counts the
	// clients still waiting, so the lookup knows when it must cache its own
	// answer.
	hasFetched bool
	finished   bool
	waiting    int
}

// detachedAnswerGrace is how long a finished recursive lookup keeps its
// answer for a client that asks again. A device whose first question timed
// out retries within a few seconds, and the lookup it started is often what
// it is waiting for.
const detachedAnswerGrace = 5 * time.Second

// errStillRunning reports that a client stopped waiting while its recursive
// lookup kept going. The lookup caches its answer when it finishes, so the
// failure says nothing about the name and must not be cached as one.
var errStillRunning = errors.New("recursive resolution is still running and will finish for a retry")

// recursiveFinishBudget is how long a recursive lookup may keep working after
// its client stopped waiting. A cold chain through several providers can take
// several seconds, more than a client waits, and finishing it means the
// client's retry is answered from the cache.
func recursiveFinishBudget(runtime *Runtime) time.Duration {
	return max(4*runtime.timeout, 8*time.Second)
}

// resolveRecursive resolves and validates a recursive request, waiting
// no longer than wait. The lookup itself runs on apart from the wait, up to
// recursiveFinishBudget, and a second client asking the same question
// meanwhile waits on the same lookup. A lookup that every client stopped
// waiting for caches its own answer when it finishes.
func (handler *Handler) resolveRecursive(ctx context.Context, request *dns.Msg, runtime *Runtime, wait time.Duration) (*dns.Msg, validationState, error) {
	// Clients share a lookup whenever they would send the same question
	// upstream, which with validation on ignores their DO and CD bits.
	upstreamRequest := request
	if runtime.dnssec != nil {
		upstreamRequest = dnssecUpstreamRequest(request)
	}
	key := coalesceKey(upstreamRequest)
	key.runtime = runtime
	handler.detachedMu.Lock()
	lookup, running := handler.detached[key]
	if !running {
		// Detached lookups are bounded like the requests that start them, so
		// a flood of names that never resolve cannot pile up work.
		if len(handler.detached) >= runtime.maxConcurrent || !handler.startBackground() {
			handler.detachedMu.Unlock()
			return handler.fetchAndValidate(ctx, request, runtime, forwarderList{}, wait)
		}
		if handler.detached == nil {
			handler.detached = make(map[inflightKey]*detachedLookup)
		}
		lookup = &detachedLookup{fetched: make(chan struct{}), done: make(chan struct{})}
		handler.detached[key] = lookup
		go handler.finishRecursiveLookup(key, lookup, request.Copy(), runtime)
	}
	lookup.waiting++
	handler.detachedMu.Unlock()
	// The client waits for the network as long as wait allows. Validation
	// then has its own budget, as it does for a lookup a client runs itself.
	waitContext, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	select {
	case <-lookup.fetched:
	case <-waitContext.Done():
		handler.detachedMu.Lock()
		fetched := lookup.hasFetched
		if !fetched {
			lookup.waiting--
		}
		handler.detachedMu.Unlock()
		if !fetched {
			return nil, validationIndeterminate, fmt.Errorf("%w: %w", errStillRunning, waitContext.Err())
		}
	}
	select {
	case <-lookup.done:
		return lookup.answer()
	case <-ctx.Done():
		return nil, validationIndeterminate, ctx.Err()
	}
}

// finishRecursiveLookup runs a detached lookup to its end. request is the
// question of the client that started it.
func (handler *Handler) finishRecursiveLookup(key inflightKey, lookup *detachedLookup, request *dns.Msg, runtime *Runtime) {
	defer handler.backgroundWG.Done()
	response, err := handler.fetchUpstream(handler.backgroundContext, request, runtime, forwarderList{}, recursiveFinishBudget(runtime))
	handler.detachedMu.Lock()
	lookup.hasFetched = true
	handler.detachedMu.Unlock()
	close(lookup.fetched)
	response, validation, err := handler.validateUpstream(handler.backgroundContext, request, runtime, response, err)
	handler.detachedMu.Lock()
	lookup.response, lookup.validation, lookup.err = response, validation, err
	lookup.finishedAt = time.Now()
	lookup.finished = true
	abandoned := lookup.waiting == 0
	handler.detachedMu.Unlock()
	close(lookup.done)
	forget := func() {
		handler.detachedMu.Lock()
		if handler.detached[key] == lookup {
			delete(handler.detached, key)
		}
		handler.detachedMu.Unlock()
	}
	if err != nil || response == nil {
		forget()
		if abandoned && handler.backgroundContext.Err() == nil {
			runtime.cacheAbandonedFailure(request)
		}
		return
	}
	// No client is left to cache the answer, so the lookup does, and their
	// retry is a cache hit, validation and all.
	if abandoned {
		runtime.cacheUpstreamAnswer(request, response.Copy(), validation)
	}
	time.AfterFunc(detachedAnswerGrace, forget)
}

// cacheAbandonedFailure caches a failure for a lookup that failed after every
// client that asked had been told it was still running. Without it each retry
// starts the same doomed walk afresh, as a name whose servers never answer
// did every two minutes for hours; with it the retries back off (RFC 9520).
// An answer kept for serve-stale is worth more than the failure, so it stays.
func (runtime *Runtime) cacheAbandonedFailure(request *dns.Msg) {
	if runtime.cache.HasStale(request) {
		return
	}
	runtime.cache.Set(request, errorResponse(request, fallbackErrorCode), true)
}

// answer returns a client's own copy of a finished lookup's result.
func (lookup *detachedLookup) answer() (*dns.Msg, validationState, error) {
	if lookup.response == nil {
		return nil, lookup.validation, lookup.err
	}
	response := lookup.response.Copy()
	// An answer kept for a retry has aged since it arrived.
	if elapsed := time.Since(lookup.finishedAt) / time.Second; elapsed > 0 {
		decrementTTLs(response, uint32(elapsed))
	}
	return response, lookup.validation, lookup.err
}
