package main

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"math/rand"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"

	blockcompiler "github.com/drudge/sable/internal/blocking"
	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/querylog"
	"github.com/drudge/sable/internal/routers"
	"github.com/drudge/sable/internal/store"
)

const (
	// The dashboard reads the newest thousand query events, so a slightly
	// larger sample guarantees a full set of rankings.
	seededQueryEvents = 1_400
	seededQueryWindow = 75 * time.Minute
	// Chart history reaches back far enough for the Month range to be drawn.
	chartHistoryLength = 30 * 24 * time.Hour
	// Buckets run slightly past the present so the newest slot on the live
	// chart is filled rather than falling off a cliff while the demo server
	// itself answers nothing.
	chartHistoryLead = 20 * time.Minute
	// Peak business hour, and how sharply traffic falls away from it.
	trafficPeakHour   = 13.0
	trafficPeakSpread = 30.0
)

// seedTraffic fills the query log and the chart history. It runs before the
// node starts, because the console adopts the stored lifetime totals as its
// baseline at startup and would otherwise overwrite them on its first flush.
func seedTraffic(ctx context.Context, dsn string, policy *demoBlockPolicy) error {
	backing, err := store.Open(ctx, "sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open demo database: %w", err)
	}
	defer backing.Close()

	random := rand.New(rand.NewSource(20260820))
	now := time.Now().Truncate(time.Second)
	if err := backdateSourceRecording(ctx, dsn, now.Add(-deviceHistoryLength-24*time.Hour)); err != nil {
		return err
	}
	if err := backing.WriteQueryEvents(ctx, seedQueryEvents(random, now, policy)); err != nil {
		return fmt.Errorf("write demo query events: %w", err)
	}
	if err := backing.WriteQueryEvents(ctx, seedPastBlocks(random, now, policy)); err != nil {
		return fmt.Errorf("write demo past blocks: %w", err)
	}
	if err := backing.WriteQueryEvents(ctx, seedDeviceHistory(random, now, policy)); err != nil {
		return fmt.Errorf("write demo device history: %w", err)
	}
	if err := backing.WriteQueryEvents(ctx, seedRefusedLookups(now)); err != nil {
		return fmt.Errorf("write demo refused lookups: %w", err)
	}
	if err := backing.WriteQueryEvents(ctx, seedRuleSetBlocks(now)); err != nil {
		return fmt.Errorf("write demo rule set blocks: %w", err)
	}
	if err := seedUniFiTraffic(ctx, backing); err != nil {
		return err
	}
	if err := seedDHCPLeases(ctx, backing, now); err != nil {
		return err
	}
	buckets, totals := seedChartHistory(random, now)
	if err := backing.RecordQueryStats(ctx, buckets, totals); err != nil {
		return fmt.Errorf("write demo chart history: %w", err)
	}
	fmt.Printf("seeded %d query events and %d chart buckets (%d lifetime queries)\n",
		seededQueryEvents, len(buckets), totals.Queries)
	return nil
}

func seedQueryEvents(random *rand.Rand, now time.Time, policy *demoBlockPolicy) []querylog.Event {
	clients := newWeightedClients(queryClients)
	resolved := newWeightedDomains(resolvedDomains)
	local := newWeightedDomains(localDomains)
	blocked := newWeightedDomains(blockedTraffic)

	events := make([]querylog.Event, 0, seededQueryEvents)
	for range seededQueryEvents {
		at := now.Add(-time.Duration(random.Int63n(int64(seededQueryWindow))))
		var domain queryDomain
		switch roll := random.Intn(100); {
		case roll < 16:
			domain = blocked.pick(random)
		case roll < 34:
			domain = local.pick(random)
		default:
			domain = resolved.pick(random)
		}
		events = append(events, seedQueryEvent(random, at, clients.pick(random), domain, policy))
	}
	return events
}

// seedPastBlocks writes the blocked queries behind each allowed override, spread
// across the days before somebody allowed the name.
func seedPastBlocks(random *rand.Rand, now time.Time, policy *demoBlockPolicy) []querylog.Event {
	events := make([]querylog.Event, 0)
	for _, block := range pastBlocks {
		clients := newWeightedClients(block.clients)
		span := time.Duration(block.from-block.to) * 24 * time.Hour
		start := now.Add(-time.Duration(block.from) * 24 * time.Hour)
		for range block.count {
			at := start.Add(time.Duration(random.Int63n(int64(span))))
			events = append(events, querylog.Event{
				OccurredAt: at, ClientIP: clients.pick(random).address, Name: block.name + ".",
				RecordType: seedRecordType(random), Class: 1, ResponseCode: 3,
				Source: querylog.SourceBlocked, Protocol: seedProtocol(random), Duration: microseconds(random, 120, 400),
				Decision: policy.blockedDecision(block.name),
			})
		}
	}
	return events
}

// deviceHistoryLength is how long ago the office's regular devices first
// appeared, well before the month Insights opens on.
const deviceHistoryLength = 40 * 24 * time.Hour

// seedDeviceHistory gives every regular device a history older than the
// Insights window, so only the scripted stories read as new, then plays out
// each device story.
func seedDeviceHistory(random *rand.Rand, now time.Time, policy *demoBlockPolicy) []querylog.Event {
	events := make([]querylog.Event, 0)
	known := make([]queryDomain, 0, len(resolvedDomains)+len(localDomains)+len(blockedTraffic))
	known = append(append(append(known, resolvedDomains...), localDomains...), blockedTraffic...)
	first := now.Add(-deviceHistoryLength)
	for _, client := range queryClients {
		for index, domain := range known {
			at := first.Add(time.Duration(index) * time.Minute)
			events = append(events, seedQueryEvent(random, at, client, domain, policy))
		}
	}
	for _, story := range deviceStories {
		client := clientWeight{address: story.address}
		if story.established {
			for index, name := range story.domains {
				at := first.Add(time.Duration(index) * time.Minute)
				events = append(events, seedQueryEvent(random, at, client, queryDomain{name: name, source: querylog.SourceUpstream}, policy))
			}
		}
		for day := story.daysFrom; day > story.daysTo; day-- {
			start := now.Add(-time.Duration(day) * 24 * time.Hour)
			span := 24 * time.Hour
			if story.officeHours {
				start = time.Date(start.Year(), start.Month(), start.Day(), 9, 0, 0, 0, start.Location())
				span = 8 * time.Hour
			}
			for range story.perDay {
				at := start.Add(time.Duration(random.Int63n(int64(span))))
				if at.After(now) {
					continue
				}
				domain := queryDomain{name: story.domains[random.Intn(len(story.domains))], source: story.source()}
				events = append(events, seedQueryEvent(random, at, client, domain, policy))
			}
		}
		if story.nightBurst > 0 {
			night := time.Date(now.Year(), now.Month(), now.Day(), 3, 0, 0, 0, now.Location())
			if night.Add(time.Hour).After(now) {
				night = night.Add(-24 * time.Hour)
			}
			for range story.nightBurst {
				at := night.Add(time.Duration(random.Int63n(int64(time.Hour))))
				domain := queryDomain{name: story.domains[random.Intn(len(story.domains))], source: querylog.SourceUpstream}
				events = append(events, seedQueryEvent(random, at, client, domain, policy))
			}
		}
		if story.heartbeat != "" {
			for at := now.Add(-24 * time.Hour); at.Before(now); at = at.Add(story.heartbeatEvery) {
				jittered := at.Add(time.Duration(random.Intn(10)-5) * time.Second)
				events = append(events, seedQueryEvent(random, jittered, client, queryDomain{name: story.heartbeat, source: story.source()}, policy))
			}
		}
		for index, name := range story.newDomains {
			at := now.Add(-20*time.Hour + time.Duration(index)*2*time.Hour)
			for range 2 + random.Intn(4) {
				events = append(events, seedQueryEvent(random, at.Add(time.Duration(random.Intn(3600))*time.Second), client, queryDomain{name: name, source: querylog.SourceUpstream}, policy))
			}
		}
		for range story.recent {
			at := now.Add(-time.Duration(random.Int63n(int64(24 * time.Hour))))
			domain := queryDomain{name: story.domains[random.Intn(len(story.domains))], source: story.source()}
			events = append(events, seedQueryEvent(random, at, client, domain, policy))
		}
	}
	// George's laptop picked up a batch of new tools in the last three days.
	george := clientWeight{address: "10.20.10.12"}
	for index, name := range georgeNewDomains {
		at := now.Add(-72*time.Hour + time.Duration(index)*3*time.Hour)
		for range 1 + random.Intn(6) {
			events = append(events, seedQueryEvent(random, at.Add(time.Duration(random.Intn(3600))*time.Second), george, queryDomain{name: name, source: querylog.SourceUpstream}, policy))
		}
	}
	return events
}

// source is where a story's daily and recent queries were answered from.
func (story deviceStory) source() querylog.Source {
	if story.refused {
		return querylog.SourceError
	}
	return querylog.SourceUpstream
}

// seedRefusedLookups is the weather station asking over IPv6 every 40 minutes
// for the last day, refused each time because recursion doesn't cover the IoT
// network. Insights reports it as Lookups refused.
func seedRefusedLookups(now time.Time) []querylog.Event {
	events := make([]querylog.Event, 0, 72)
	for step := range 36 {
		at := now.Add(-time.Duration(step)*40*time.Minute - 3*time.Minute)
		name := "api.weather.com."
		if step%3 == 0 {
			name = "rtupdate.wunderground.com."
		}
		for _, recordType := range []uint16{dns.TypeA, dns.TypeAAAA} {
			events = append(events, querylog.Event{
				OccurredAt: at, ClientIP: refusedStationAddress, Name: name, RecordType: recordType, Class: dns.ClassINET,
				ResponseCode: dns.RcodeRefused, Source: querylog.SourceError, Protocol: "UDP", Duration: 60 * time.Microsecond,
				Decision: querylog.Decision{Policy: querylog.PolicyNotEvaluated, Resolver: querylog.ResolverNotAllowed},
			})
		}
	}
	return events
}

// seedRuleSetBlocks is a warehouse handheld trying TikTok and YouTube on
// breaks over the last few hours, blocked each time by the Warehouse rule
// set's apps, and Instagram during its shift, blocked by the Shift schedule,
// so the query log names the rule set, the schedule, and the app. Reddit,
// which the rule set doesn't block, gets through.
func seedRuleSetBlocks(now time.Time) []querylog.Event {
	names := []string{"www.tiktok.com.", "v16-webapp.tiktokcdn.com.", "www.youtube.com.", "i.ytimg.com."}
	rules := []string{"tiktok.com", "tiktokcdn.com", "youtube.com", "ytimg.com"}
	events := make([]querylog.Event, 0, 12*len(names)+10)
	for step := range 12 {
		at := now.Add(-time.Duration(step)*17*time.Minute - 90*time.Second)
		index := step % len(names)
		events = append(events, querylog.Event{
			OccurredAt: at, ClientIP: "10.20.20.118", Name: names[index], RecordType: dns.TypeA, Class: dns.ClassINET,
			ResponseCode: dns.RcodeNameError, Source: querylog.SourceBlocked, Protocol: "UDP", Duration: 140 * time.Microsecond,
			Decision: querylog.Decision{Policy: querylog.PolicyBlocked, PolicyRule: rules[index], RuleSet: "Warehouse", OwnRule: true, Resolver: querylog.ResolverBlocked},
		})
	}
	// Instagram is blocked only during the shift, which started two hours
	// before the demo did.
	shiftNames := []string{"www.instagram.com.", "scontent.cdninstagram.com."}
	shiftRules := []string{"instagram.com", "cdninstagram.com"}
	for step := range 6 {
		index := step % len(shiftNames)
		events = append(events, querylog.Event{
			OccurredAt: now.Add(-time.Duration(step)*19*time.Minute - 4*time.Minute), ClientIP: "10.20.20.118", Name: shiftNames[index], RecordType: dns.TypeA, Class: dns.ClassINET,
			ResponseCode: dns.RcodeNameError, Source: querylog.SourceBlocked, Protocol: "UDP", Duration: 130 * time.Microsecond,
			Decision: querylog.Decision{Policy: querylog.PolicyBlocked, PolicyRule: shiftRules[index], RuleSet: "Warehouse", OwnRule: true, Schedule: "Shift", Resolver: querylog.ResolverBlocked},
		})
	}
	for step := range 4 {
		events = append(events, querylog.Event{
			OccurredAt: now.Add(-time.Duration(step)*23*time.Minute - 7*time.Minute), ClientIP: "10.20.20.118", Name: "www.reddit.com.", RecordType: dns.TypeA, Class: dns.ClassINET,
			Source: querylog.SourceUpstream, Protocol: "UDP", Answer: "151.101.1.140", Duration: 18 * time.Millisecond,
			Decision: querylog.Decision{Policy: querylog.PolicyNoMatch, RuleSet: "Warehouse", Resolver: querylog.ResolverForwarded},
		})
	}
	return events
}

func seedQueryEvent(random *rand.Rand, at time.Time, client clientWeight, domain queryDomain, policy *demoBlockPolicy) querylog.Event {
	responseCode, answer, duration := 0, "", time.Duration(0)
	switch domain.source {
	case querylog.SourceBlocked:
		responseCode = 3
		duration = microseconds(random, 120, 400)
	case querylog.SourceAuthoritative:
		answer = fmt.Sprintf("10.20.%d.%d", 10+10*random.Intn(3), 11+random.Intn(40))
		duration = microseconds(random, 200, 900)
	case querylog.SourceCache:
		answer = fmt.Sprintf("104.18.%d.%d", random.Intn(60), random.Intn(255))
		duration = microseconds(random, 90, 500)
	case querylog.SourceError:
		responseCode = 5
		duration = microseconds(random, 10, 80)
	default:
		answer = fmt.Sprintf("151.101.%d.%d", random.Intn(80), random.Intn(255))
		duration = microseconds(random, 8_000, 52_000)
		// A small share of upstream lookups genuinely do not exist.
		if random.Intn(100) < 3 {
			responseCode, answer = 3, ""
		}
	}
	return querylog.Event{
		OccurredAt: at, ClientIP: client.address, Name: domain.name + ".",
		RecordType: seedRecordType(random), Class: 1, ResponseCode: responseCode,
		Source: domain.source, Protocol: seedProtocol(random), Answer: answer, Duration: duration,
		Decision: seedQueryDecision(domain, policy),
	}
}

func seedQueryDecision(domain queryDomain, policy *demoBlockPolicy) querylog.Decision {
	switch domain.source {
	case querylog.SourceBlocked:
		return policy.blockedDecision(domain.name)
	case querylog.SourceAuthoritative:
		return querylog.Decision{Policy: querylog.PolicyNotEvaluated, Resolver: querylog.ResolverAuthoritative}
	case querylog.SourceCache:
		return querylog.Decision{Policy: querylog.PolicyNoMatch, Cache: querylog.CacheHit, Resolver: querylog.ResolverCache}
	case querylog.SourceError:
		return querylog.Decision{Policy: querylog.PolicyNotEvaluated, Resolver: querylog.ResolverNotAllowed}
	default:
		return querylog.Decision{Policy: querylog.PolicyNoMatch, Cache: querylog.CacheMiss, Resolver: querylog.ResolverForwarded, DNSSEC: querylog.DNSSECIndeterminate}
	}
}

func microseconds(random *rand.Rand, low, high int) time.Duration {
	return time.Duration(low+random.Intn(high-low)) * time.Microsecond
}

// seedRecordType mirrors the mix a browser-heavy office produces: mostly A and
// AAAA, with a tail of HTTPS, TXT, MX, and PTR.
func seedRecordType(random *rand.Rand) uint16 {
	switch roll := random.Intn(100); {
	case roll < 62:
		return 1
	case roll < 88:
		return 28
	case roll < 93:
		return 65
	case roll < 96:
		return 16
	case roll < 98:
		return 15
	default:
		return 12
	}
}

func seedProtocol(random *rand.Rand) string {
	switch roll := random.Intn(100); {
	case roll < 8:
		return "tcp"
	case roll < 14:
		return "dot"
	case roll < 18:
		return "doh"
	default:
		return "udp"
	}
}

// seedChartHistory writes one bucket per minute across the charted history and
// the lifetime totals those buckets add up to.
func seedChartHistory(random *rand.Rand, now time.Time) ([]store.QueryStatsBucket, store.QueryStatsTotals) {
	start := now.Add(-chartHistoryLength).Truncate(time.Minute)
	end := now.Add(chartHistoryLead)
	buckets := make([]store.QueryStatsBucket, 0, int(chartHistoryLength/time.Minute))
	totals := store.QueryStatsTotals{}
	for at := start; at.Before(end); at = at.Add(time.Minute) {
		rate := businessHourShape(at) * 46
		queries := uint64(math.Max(0, rate+random.NormFloat64()*rate*0.22))
		if queries == 0 {
			continue
		}
		blocked := uint64(float64(queries) * (0.13 + random.Float64()*0.06))
		nxDomain := blocked + uint64(float64(queries)*random.Float64()*0.015)
		serverFailures := uint64(0)
		if random.Intn(14) == 0 {
			serverFailures = uint64(random.Intn(3))
		}
		refused := uint64(0)
		if random.Intn(40) == 0 {
			refused = 1
		}
		cacheHits := uint64(float64(queries) * (0.58 + random.Float64()*0.14))
		delta := store.QueryStatsDelta{
			Queries:        queries,
			NoError:        saturatingSub(queries, nxDomain+serverFailures+refused),
			ServerFailures: serverFailures,
			NXDomain:       nxDomain,
			Refused:        refused,
			Blocked:        blocked,
			CacheHits:      cacheHits,
			CacheMisses:    saturatingSub(queries, blocked+cacheHits),
		}
		buckets = append(buckets, store.QueryStatsBucket{Start: at.UTC(), QueryStatsDelta: delta})
		addDelta(&totals, delta)
	}
	completeTotals(&totals)
	return buckets, totals
}

// businessHourShape returns the share of peak traffic a moment in the week
// carries, so the chart reads like an office rather than a flat line.
func businessHourShape(at time.Time) float64 {
	hour := float64(at.Hour()) + float64(at.Minute())/60
	share := 0.34 + 0.66*math.Exp(-math.Pow(hour-trafficPeakHour, 2)/trafficPeakSpread)
	if hour < 6 {
		share = 0.16
	}
	if weekday := at.Weekday(); weekday == time.Saturday || weekday == time.Sunday {
		share *= 0.28
	}
	return share
}

func addDelta(totals *store.QueryStatsTotals, delta store.QueryStatsDelta) {
	totals.Queries += delta.Queries
	totals.NoError += delta.NoError
	totals.ServerFailures += delta.ServerFailures
	totals.NXDomain += delta.NXDomain
	totals.Refused += delta.Refused
	totals.Blocked += delta.Blocked
	totals.CacheHits += delta.CacheHits
	totals.CacheMisses += delta.CacheMisses
}

// completeTotals derives the counters the chart does not bucket but the stat
// cards still show, keeping them in proportion to the charted traffic.
func completeTotals(totals *store.QueryStatsTotals) {
	totals.Failures = totals.ServerFailures
	totals.UpstreamErrors = totals.ServerFailures + totals.Queries/900
	totals.RoutedQueries = totals.Queries / 26
	totals.LocalAnswers = totals.Queries / 18
	totals.AuthoritativeAnswers = uint64(float64(totals.Queries) * 0.17)
	totals.DNSSECSecure = uint64(float64(totals.CacheMisses) * 0.41)
	totals.DNSSECInsecure = uint64(float64(totals.CacheMisses) * 0.58)
	totals.DNSSECBogus = totals.CacheMisses / 700
}

// saturatingSub keeps a thin bucket from wrapping an unsigned counter around.
func saturatingSub(value, subtract uint64) uint64 {
	if subtract >= value {
		return 0
	}
	return value - subtract
}

// weighted draws from a fixture in proportion to each entry's weight.
type weighted[T any] struct {
	items      []T
	cumulative []int
	total      int
}

func newWeighted[T any](items []T, weight func(T) int) *weighted[T] {
	table := &weighted[T]{items: items}
	for _, item := range items {
		table.total += weight(item)
		table.cumulative = append(table.cumulative, table.total)
	}
	return table
}

func newWeightedClients(items []clientWeight) *weighted[clientWeight] {
	return newWeighted(items, func(item clientWeight) int { return item.weight })
}

func newWeightedDomains(items []queryDomain) *weighted[queryDomain] {
	return newWeighted(items, func(item queryDomain) int { return item.weight })
}

func (table *weighted[T]) pick(random *rand.Rand) T {
	target := random.Intn(table.total)
	for index, boundary := range table.cumulative {
		if target < boundary {
			return table.items[index]
		}
	}
	return table.items[len(table.items)-1]
}

// demoBlockPolicy answers which rule and which sources block a name, compiled
// from the demo's own block list files so seeded decisions match what Sable
// would record for the same query.
type demoBlockPolicy struct {
	owners map[string][]string
}

func loadDemoBlockPolicy(directory string, blocking config.Blocking) (*demoBlockPolicy, error) {
	sources := make([]blockcompiler.Source, 0, len(blocking.Lists))
	for _, list := range blocking.Lists {
		sources = append(sources, blockcompiler.Source{Name: list.Name, Path: list.Path, Format: blockcompiler.Format(list.Format)})
	}
	compiled, err := blockcompiler.Compile(directory, blocking.Domains, sources)
	if err != nil {
		return nil, fmt.Errorf("compile demo block lists: %w", err)
	}
	policy := &demoBlockPolicy{owners: make(map[string][]string, len(compiled.Domains))}
	for index, domain := range compiled.Domains {
		policy.owners[domain] = compiled.OwnerSets[compiled.Owners[index]]
	}
	return policy, nil
}

func (policy *demoBlockPolicy) blockedDecision(name string) querylog.Decision {
	decision := querylog.Decision{Policy: querylog.PolicyBlocked, PolicyRule: name, Resolver: querylog.ResolverBlocked}
	for candidate := name; candidate != ""; {
		if sources, found := policy.owners[candidate]; found {
			decision.PolicyRule, decision.PolicySources = candidate, sources
			break
		}
		_, rest, cut := strings.Cut(candidate, ".")
		if !cut {
			break
		}
		candidate = rest
	}
	return decision
}

// backdateSourceRecording dates the start of block-source recording to the
// start of the seeded history. The history is written after this database was
// created, so without it every seeded query would predate the recording.
func backdateSourceRecording(ctx context.Context, dsn string, since time.Time) error {
	database, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open demo database: %w", err)
	}
	defer database.Close()
	if _, err := database.ExecContext(ctx,
		"UPDATE sable_metadata SET value = ? WHERE key IN ('query_log_rollup_blocked_source_since', 'query_log_rollup_blocked_client_since', 'query_log_client_seen_since', 'query_log_rollup_app_since', 'query_log_rollup_app_failed_since')",
		since.UTC().Format(time.RFC3339Nano),
	); err != nil {
		return fmt.Errorf("backdate demo source recording: %w", err)
	}
	return nil
}

// seedUniFiTraffic writes the day of hourly traffic readings the UniFi sync
// would have kept for the silent clients, so Insights can show that they
// moved traffic across the whole day without waiting a day for the sync to
// watch it.
func seedUniFiTraffic(ctx context.Context, backing *store.Store) error {
	for hours := 26; hours >= 1; hours-- {
		at := demoStarted.Add(-time.Duration(hours) * time.Hour)
		inventory := routers.Inventory{}
		for _, host := range silentStations {
			uptime, bytes := stationTraffic(host, at)
			inventory.Stations = append(inventory.Stations, routers.Station{
				MAC: host.MAC, Name: host.Name, Address: netip.MustParseAddr(host.Address), NetworkID: host.NetworkID,
				Uptime: uptime, Bytes: bytes, LastSeen: at,
			})
		}
		if err := backing.RecordUniFiReading(ctx, inventory, at); err != nil {
			return fmt.Errorf("write demo UniFi traffic: %w", err)
		}
	}
	return nil
}
