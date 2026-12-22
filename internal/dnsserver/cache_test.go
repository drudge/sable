package dnsserver

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/drudge/sable/internal/querylog"
)

func TestResponseCacheReturnsIndependentResponseWithAdjustedIDAndTTL(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := NewResponseCache(16)
	cache.now = func() time.Time { return clock }
	request := cacheRequest("Example.COM.", 100)
	response := positiveResponse(request, 60)

	if !cache.Set(request, response, true) {
		t.Fatal("Set() = false, want response cached")
	}
	clock = clock.Add(7 * time.Second)
	lookup := cacheRequest("example.com.", 900)
	cached, found := cache.Get(lookup)
	if !found {
		t.Fatal("Get() found = false, want true")
	}
	if cached.Id != lookup.Id {
		t.Fatalf("response ID = %d, want %d", cached.Id, lookup.Id)
	}
	if cached.Answer[0].Header().Ttl != 53 {
		t.Fatalf("cached TTL = %d, want 53", cached.Answer[0].Header().Ttl)
	}
	if response.Answer[0].Header().Ttl != 60 {
		t.Fatalf("source response TTL = %d, want unchanged 60", response.Answer[0].Header().Ttl)
	}
}

func TestResponseCacheLifetimeIgnoresOtherSectionTTLs(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := NewResponseCache(4)
	cache.now = func() time.Time { return clock }
	request := cacheRequest("example.com.", 1)
	response := positiveResponse(request, 10)
	// A short-lived glue record riding along says nothing about how long the
	// answer is good for, so it must not shorten the entry.
	response.Extra = append(response.Extra, &dns.A{
		Hdr: dns.RR_Header{Name: "ns.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3},
		A:   net.ParseIP("192.0.2.2"),
	})
	cache.Set(request, response, true)

	clock = clock.Add(3 * time.Second)
	if _, found := cache.Get(request); !found {
		t.Fatal("Get() found = false while the answer was still valid")
	}
	clock = clock.Add(7 * time.Second)
	if _, found := cache.Get(request); found {
		t.Fatal("Get() found = true after the answer TTL elapsed")
	}
}

func TestResponseCacheSweepReclaimsUnreadEntries(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := NewResponseCache(4)
	cache.now = func() time.Time { return clock }
	request := cacheRequest("example.com.", 1)
	cache.Set(request, positiveResponse(request, 10), true)

	clock = clock.Add(11 * time.Second)
	// Nothing looks this entry up again, so only the sweeper can release its slot.
	if cache.Len() != 1 {
		t.Fatalf("Len() = %d before sweep, want the expired entry still held", cache.Len())
	}
	if removed := cache.SweepExpired(); removed != 1 {
		t.Fatalf("SweepExpired() = %d, want 1", removed)
	}
	if cache.Len() != 0 {
		t.Fatalf("Len() = %d after sweep, want 0", cache.Len())
	}
}

func TestResponseCacheUsesSOAMinimumForNegativeResponse(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := NewResponseCache(4)
	cache.now = func() time.Time { return clock }
	request := cacheRequest("missing.example.", 1)
	response := new(dns.Msg)
	response.SetRcode(request, dns.RcodeNameError)
	response.Ns = append(response.Ns, &dns.SOA{
		Hdr:    dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 30},
		Ns:     "ns.example.",
		Mbox:   "hostmaster.example.",
		Minttl: 5,
	})
	if !cache.Set(request, response, true) {
		t.Fatal("Set() = false, want negative response cached")
	}

	clock = clock.Add(5 * time.Second)
	if _, found := cache.Get(request); found {
		t.Fatal("Get() found = true after SOA minimum elapsed")
	}
}

func TestResponseCacheAppliesConfiguredTTLLimits(t *testing.T) {
	t.Parallel()

	cache := NewResponseCacheWithOptions(4, CacheOptions{MinimumTTL: 10, MaximumTTL: 60})
	shortRequest := cacheRequest("short.example.", 1)
	longRequest := cacheRequest("long.example.", 2)
	if !cache.Set(shortRequest, positiveResponse(shortRequest, 3), true) {
		t.Fatal("Set(short) = false, want true")
	}
	if !cache.Set(longRequest, positiveResponse(longRequest, 600), true) {
		t.Fatal("Set(long) = false, want true")
	}

	shortResponse, found := cache.Get(shortRequest)
	if !found || shortResponse.Answer[0].Header().Ttl != 10 {
		t.Fatalf("short cached TTL = %v, want 10", cachedAnswerTTL(shortResponse, found))
	}
	longResponse, found := cache.Get(longRequest)
	if !found || longResponse.Answer[0].Header().Ttl != 60 {
		t.Fatalf("long cached TTL = %v, want 60", cachedAnswerTTL(longResponse, found))
	}
}

func TestResponseCacheAppliesConfiguredNegativeAndFailureTTLs(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := NewResponseCacheWithOptions(4, CacheOptions{NegativeTTL: 45, FailureTTL: 7})
	cache.now = func() time.Time { return clock }

	negativeRequest := cacheRequest("missing.example.", 1)
	negative := new(dns.Msg)
	negative.SetRcode(negativeRequest, dns.RcodeNameError)
	negative.Ns = append(negative.Ns, &dns.SOA{
		Hdr:    dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 5},
		Ns:     "ns.example.",
		Mbox:   "hostmaster.example.",
		Minttl: 5,
	})
	if !cache.Set(negativeRequest, negative, true) {
		t.Fatal("Set(negative) = false, want true")
	}
	// The zone asked to be forgotten in five seconds. The configured value is a
	// ceiling, so it must not stretch that out to forty-five.
	if cached, found := cache.Get(negativeRequest); !found || cached.Ns[0].Header().Ttl != 5 {
		t.Fatalf("negative cached TTL = %v, want the SOA's 5", cachedAuthorityTTL(cached, found))
	}

	patientRequest := cacheRequest("absent.example.", 1)
	patient := new(dns.Msg)
	patient.SetRcode(patientRequest, dns.RcodeNameError)
	patient.Ns = append(patient.Ns, &dns.SOA{
		Hdr:    dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 600},
		Ns:     "ns.example.",
		Mbox:   "hostmaster.example.",
		Minttl: 600,
	})
	if !cache.Set(patientRequest, patient, true) {
		t.Fatal("Set(patient negative) = false, want true")
	}
	// A zone asking for ten minutes is held only as long as the ceiling allows.
	if cached, found := cache.Get(patientRequest); !found || cached.Ns[0].Header().Ttl != 45 {
		t.Fatalf("negative cached TTL = %v, want the configured cap of 45", cachedAuthorityTTL(cached, found))
	}

	failureRequest := cacheRequest("failure.example.", 2)
	failure := new(dns.Msg)
	failure.SetRcode(failureRequest, dns.RcodeServerFailure)
	if !cache.Set(failureRequest, failure, true) {
		t.Fatal("Set(SERVFAIL) = false, want failure cached")
	}
	clock = clock.Add(6 * time.Second)
	if cached, found := cache.Get(failureRequest); !found || cached.Rcode != dns.RcodeServerFailure {
		t.Fatal("Get(SERVFAIL) found = false before configured expiration")
	}
	clock = clock.Add(time.Second)
	if _, found := cache.Get(failureRequest); found {
		t.Fatal("Get(SERVFAIL) found = true at configured expiration")
	}
}

func TestResponseCacheServesExpiredResponseOnlyAsStaleFallback(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := NewResponseCacheWithOptions(4, CacheOptions{
		ServeStale: true, StaleTTL: 30, StaleAnswerTTL: 12,
	})
	cache.now = func() time.Time { return clock }
	request := cacheRequest("stale.example.", 1)
	if !cache.Set(request, positiveResponse(request, 5), true) {
		t.Fatal("Set() = false, want true")
	}

	if _, found := cache.GetStale(request); found {
		t.Fatal("GetStale() found fresh response")
	}
	clock = clock.Add(5 * time.Second)
	if _, found := cache.Get(request); found {
		t.Fatal("Get() found expired response")
	}
	stale, found := cache.GetStale(request)
	if !found {
		t.Fatal("GetStale() found = false inside stale window")
	}
	if stale.Answer[0].Header().Ttl != 12 {
		t.Fatalf("stale response TTL = %d, want 12", stale.Answer[0].Header().Ttl)
	}
	clock = clock.Add(30 * time.Second)
	if _, found := cache.GetStale(request); found {
		t.Fatal("GetStale() found = true after stale window")
	}
}

func TestResponseCacheUsesStaleRetryWindowAfterFailedRefresh(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := NewResponseCacheWithOptions(4, CacheOptions{
		ServeStale: true, StaleTTL: 60, StaleAnswerTTL: 12, StaleResetTTL: 10,
	})
	cache.now = func() time.Time { return clock }
	request := cacheRequest("retry-stale.example.", 1)
	cache.Set(request, positiveResponse(request, 5), true)
	clock = clock.Add(5 * time.Second)
	if _, found := cache.GetStale(request); !found {
		t.Fatal("GetStale() found = false")
	}
	if response, found := cache.Get(request); !found || response.Answer[0].Header().Ttl != 12 {
		t.Fatalf("Get() during stale retry window found = %v, response = %+v", found, response)
	}
	clock = clock.Add(10 * time.Second)
	if _, found := cache.Get(request); found {
		t.Fatal("Get() found stale response after retry window")
	}
}

func TestResponseCacheElectsSinglePopularPrefetch(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := NewResponseCacheWithOptions(4, CacheOptions{
		PrefetchMinTTL: 30, PrefetchAtTTL: 10, PrefetchSample: 5 * time.Minute, PrefetchHits: 24,
	})
	cache.now = func() time.Time { return clock }
	request := cacheRequest("popular.example.", 1)
	cache.Set(request, positiveResponse(request, 60), true)
	clock = clock.Add(51 * time.Second)

	if _, found, claim := cache.GetWithPrefetch(request); !found || claim.Held() {
		t.Fatalf("first hit found = %v, held = %v; want found without election", found, claim.Held())
	}
	_, found, claim := cache.GetWithPrefetch(request)
	if !found || !claim.Held() {
		t.Fatalf("second hit found = %v, held = %v; want one election", found, claim.Held())
	}
	if _, _, duplicate := cache.GetWithPrefetch(request); duplicate.Held() {
		t.Fatal("third hit elected duplicate refresh")
	}
	claim.Release()
	if _, _, again := cache.GetWithPrefetch(request); !again.Held() {
		t.Fatal("hit after Release() did not re-elect refresh")
	}
}

// A plain Get, as an internal lookup or an ANAME flatten does, counts the hit
// but has no way to refresh the entry, so it must not keep the election from
// the next client hit that can.
func TestResponseCacheGetLeavesPrefetchElectable(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := NewResponseCacheWithOptions(4, CacheOptions{
		PrefetchMinTTL: 30, PrefetchAtTTL: 10, PrefetchSample: 5 * time.Minute, PrefetchHits: 24,
	})
	cache.now = func() time.Time { return clock }
	request := cacheRequest("popular.example.", 1)
	cache.Set(request, positiveResponse(request, 60), true)
	clock = clock.Add(51 * time.Second)

	if _, found := cache.Get(request); !found {
		t.Fatal("first Get() missed")
	}
	if _, found := cache.Get(request); !found {
		t.Fatal("second Get() missed")
	}
	if _, found, claim := cache.GetWithPrefetch(request); !found || !claim.Held() {
		t.Fatalf("client hit after Get() found = %v, held = %v; want the election", found, claim.Held())
	}
	if candidates := cache.PrefetchCandidates(10); len(candidates) != 0 {
		t.Fatalf("PrefetchCandidates() = %d after the client hit won, want the election exclusive", len(candidates))
	}
}

func TestResponseCacheExportRestoreRoundTrip(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	options := CacheOptions{ServeStale: true, StaleTTL: 60, StaleAnswerTTL: 10, StaleResetTTL: 5}
	source := NewResponseCacheWithOptions(4, options)
	source.now = func() time.Time { return clock }
	request := cacheRequest("persisted.example.", 1)
	source.Set(request, positiveResponse(request, 60), true)
	clock = clock.Add(7 * time.Second)
	entries, err := source.Export()
	if err != nil || len(entries) != 1 {
		t.Fatalf("Export() = %d entries, %v; want 1, nil", len(entries), err)
	}

	restored := NewResponseCacheWithOptions(4, options)
	restored.now = func() time.Time { return clock }
	count, err := restored.Restore(entries)
	if err != nil || count != 1 {
		t.Fatalf("Restore() = %d, %v; want 1, nil", count, err)
	}
	response, found := restored.Get(request)
	if !found || response.Answer[0].Header().Ttl != 53 {
		t.Fatalf("restored response found = %v, TTL = %v; want true, 53", found, cachedAnswerTTL(response, found))
	}
}

func TestHandlerReturnsStaleAfterConfiguredMaximumWait(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.CacheSize = 4
	configuration.ServeStale = true
	configuration.CacheStaleTTL = 60
	configuration.CacheStaleAnswerTTL = 12
	configuration.CacheStaleResetTTL = 10
	configuration.CacheStaleMaxWait = time.Millisecond
	configuration.Timeout = 20 * time.Millisecond
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	runtime.cache.now = func() time.Time { return clock }
	request := cacheRequest("slow-upstream.example.", 1)
	runtime.cache.Set(request, positiveResponse(request, 5), true)
	clock = clock.Add(5 * time.Second)
	handler := NewHandler(runtime)
	handler.upstreamExchange = func(ctx context.Context, _ *dns.Msg, _ string, _ time.Duration) (*dns.Msg, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	started := time.Now()
	result := handler.resolve(request, runtime)
	if elapsed := time.Since(started); elapsed >= configuration.Timeout {
		t.Fatalf("stale resolution took %s, want less than upstream timeout %s", elapsed, configuration.Timeout)
	}
	if result.source != querylog.SourceCache || len(result.response.Answer) != 1 || result.response.Answer[0].Header().Ttl != 12 {
		t.Fatalf("stale resolution = source %q response %+v", result.source, result.response)
	}
}

func TestHandlerZeroStaleWaitAnswersAtOnceAndRefreshes(t *testing.T) {
	t.Parallel()

	configuration := testRuntimeConfig()
	configuration.CacheSize = 4
	configuration.ServeStale = true
	configuration.CacheStaleTTL = 60
	configuration.CacheStaleAnswerTTL = 12
	configuration.CacheStaleResetTTL = 10
	configuration.CacheStaleMaxWait = 0
	configuration.Timeout = 5 * time.Second
	runtime, err := Compile(configuration)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	runtime.cache.now = func() time.Time { return clock }
	request := cacheRequest("optimistic.example.", 1)
	runtime.cache.Set(request, positiveResponse(request, 5), true)
	clock = clock.Add(5 * time.Second)
	handler := NewHandler(runtime)
	release := make(chan struct{})
	handler.upstreamExchange = func(ctx context.Context, query *dns.Msg, _ string, _ time.Duration) (*dns.Msg, error) {
		select {
		case <-release:
			return positiveResponse(query, 300), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	result := handler.resolve(request, runtime)
	if result.source != querylog.SourceCache || len(result.response.Answer) != 1 || result.response.Answer[0].Header().Ttl != 12 {
		t.Fatalf("optimistic resolution = source %q response %+v, want the stale answer with TTL 12", result.source, result.response)
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, found := runtime.cache.Get(request)
		if found && response.Answer[0].Header().Ttl > 12 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("background refresh never replaced the stale entry: found = %v, TTL = %v", found, cachedAnswerTTL(response, found))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestResponseCacheRemainsBounded(t *testing.T) {
	t.Parallel()

	const capacity = 8
	cache := NewResponseCache(capacity)
	for index := range 100 {
		request := cacheRequest(fmt.Sprintf("host-%d.example.", index), uint16(index))
		cache.Set(request, positiveResponse(request, 60), true)
	}
	if cache.Len() > capacity {
		t.Fatalf("Len() = %d, want at most %d", cache.Len(), capacity)
	}
}

func TestResponseCacheClearReturnsRemovedEntries(t *testing.T) {
	t.Parallel()

	cache := NewResponseCache(4)
	for index := range 3 {
		request := cacheRequest(fmt.Sprintf("clear-%d.example.", index), uint16(index))
		cache.Set(request, positiveResponse(request, 60), true)
	}
	if removed := cache.Clear(); removed != 3 {
		t.Fatalf("Clear() = %d, want 3", removed)
	}
	if cache.Len() != 0 {
		t.Fatalf("Len() = %d after Clear(), want 0", cache.Len())
	}
}

func TestResponseCacheSnapshotIsSortedAndAdjustsTTLs(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := NewResponseCache(8)
	cache.now = func() time.Time { return clock }
	for _, name := range []string{"z.example.", "a.example."} {
		request := cacheRequest(name, 1)
		cache.Set(request, positiveResponse(request, 60), true)
	}
	clock = clock.Add(7 * time.Second)

	snapshot := cache.Snapshot()
	if len(snapshot) != 2 {
		t.Fatalf("Snapshot() length = %d, want 2", len(snapshot))
	}
	if snapshot[0].Name != "a.example." || snapshot[1].Name != "z.example." {
		t.Fatalf("Snapshot() names = %q, %q, want sorted", snapshot[0].Name, snapshot[1].Name)
	}
	if snapshot[0].RemainingTTL != 53 || snapshot[0].Records[0].TTL != 53 {
		t.Fatalf("Snapshot() TTLs = remaining %d record %d, want 53", snapshot[0].RemainingTTL, snapshot[0].Records[0].TTL)
	}
}

func TestHandlerActivationPreservesCompatibleCache(t *testing.T) {
	t.Parallel()

	activeConfiguration := testRuntimeConfig()
	activeConfiguration.CacheSize = 16
	active, err := Compile(activeConfiguration)
	if err != nil {
		t.Fatalf("Compile(active) error = %v", err)
	}
	request := cacheRequest("preserved.example.", 1)
	active.cache.Set(request, positiveResponse(request, 60), true)
	handler := NewHandler(active)
	candidateConfiguration := activeConfiguration
	candidateConfiguration.Timeout = 2 * time.Second
	candidateConfiguration.Blocking = true
	candidateConfiguration.BlockedDomains = []string{"ads.example"}
	candidate, err := Compile(candidateConfiguration)
	if err != nil {
		t.Fatalf("Compile(candidate) error = %v", err)
	}

	handler.Activate(candidate)
	if handler.Stats().CacheEntries != 1 {
		t.Fatalf("CacheEntries = %d, want compatible cache preserved", handler.Stats().CacheEntries)
	}
}

func TestHandlerActivationClearsCacheWhenForwardingPolicyChanges(t *testing.T) {
	t.Parallel()

	activeConfiguration := testRuntimeConfig()
	activeConfiguration.CacheSize = 16
	active, err := Compile(activeConfiguration)
	if err != nil {
		t.Fatalf("Compile(active) error = %v", err)
	}
	request := cacheRequest("route-change.example.", 1)
	active.cache.Set(request, positiveResponse(request, 60), true)
	handler := NewHandler(active)
	candidateConfiguration := activeConfiguration
	candidateConfiguration.Routes = []ForwardingRoute{{
		Domain: "example", Forwarders: []string{"192.0.2.53:53"},
	}}
	candidate, err := Compile(candidateConfiguration)
	if err != nil {
		t.Fatalf("Compile(candidate) error = %v", err)
	}

	handler.Activate(candidate)
	if handler.Stats().CacheEntries != 0 {
		t.Fatalf("CacheEntries = %d, want route change to clear cache", handler.Stats().CacheEntries)
	}
}

func TestResponseCacheSkipsEDNSOptionsAndTransientFailures(t *testing.T) {
	t.Parallel()

	cache := NewResponseCache(4)
	request := cacheRequest("example.com.", 1)
	request.IsEdns0().Option = append(request.IsEdns0().Option, &dns.EDNS0_SUBNET{})
	if cache.Set(request, positiveResponse(request, 60), true) {
		t.Fatal("Set() = true for request with response-varying EDNS options")
	}

	request = cacheRequest("example.com.", 2)
	response := new(dns.Msg)
	response.SetRcode(request, dns.RcodeServerFailure)
	if cache.Set(request, response, true) {
		t.Fatal("Set() = true for SERVFAIL response")
	}
}

func TestResponseCacheIgnoresHopByHopEDNSOptions(t *testing.T) {
	t.Parallel()

	cache := NewResponseCache(4)
	padded := cacheRequest("example.com.", 1)
	padded.IsEdns0().Option = append(padded.IsEdns0().Option,
		&dns.EDNS0_PADDING{Padding: make([]byte, 32)},
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "2436313a4d7a5f21"},
	)
	response := positiveResponse(padded, 60)
	response.SetEdns0(dns.DefaultMsgSize, true)
	response.IsEdns0().Option = append(response.IsEdns0().Option,
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "2436313a4d7a5f215365727665724330"},
	)

	if !cache.Set(padded, response, true) {
		t.Fatal("Set() = false for a padded request, want it cached")
	}
	cached, found := cache.Get(padded)
	if !found {
		t.Fatal("Get() found = false for a padded request, want a cache hit")
	}
	if option := cached.IsEdns0(); option != nil && len(option.Option) != 0 {
		t.Fatalf("cached response carries hop-scoped options %v, want them stripped", option.Option)
	}

	plain := cacheRequest("example.com.", 2)
	if _, found := cache.Get(plain); !found {
		t.Fatal("Get() found = false for a plain request, want the padded entry to serve it")
	}
	cookied := cacheRequest("example.com.", 3)
	cookied.IsEdns0().Option = append(cookied.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "1111111111111111"})
	if _, found := cache.Get(cookied); !found {
		t.Fatal("Get() found = false for a differently cookied request, want a cache hit")
	}
}

func BenchmarkResponseCacheHit(b *testing.B) {
	cache := NewResponseCache(65_536)
	request := cacheRequest("example.com.", 1)
	cache.Set(request, positiveResponse(request, 300), true)
	b.ReportAllocs()
	for b.Loop() {
		_, _ = cache.Get(request)
	}
}

func cacheRequest(name string, id uint16) *dns.Msg {
	request := new(dns.Msg)
	request.Id = id
	request.SetQuestion(name, dns.TypeA)
	request.SetEdns0(dns.DefaultMsgSize, true)
	return request
}

func positiveResponse(request *dns.Msg, ttl uint32) *dns.Msg {
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = append(response.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   net.ParseIP("192.0.2.1"),
	})
	return response
}

func cachedAnswerTTL(message *dns.Msg, found bool) any {
	if !found || message == nil || len(message.Answer) == 0 {
		return "missing"
	}
	return message.Answer[0].Header().Ttl
}

func cachedAuthorityTTL(message *dns.Msg, found bool) any {
	if !found || message == nil || len(message.Ns) == 0 {
		return "missing"
	}
	return message.Ns[0].Header().Ttl
}

func clientQuery(name string, udpSize uint16, dnssecOK, checkingDisabled bool) *dns.Msg {
	request := new(dns.Msg)
	request.SetQuestion(name, dns.TypeA)
	request.CheckingDisabled = checkingDisabled
	if udpSize > 0 {
		request.SetEdns0(udpSize, dnssecOK)
	}
	return request
}

func TestResponseCacheSharesOneEntryAcrossClientShapes(t *testing.T) {
	t.Parallel()

	cache := NewResponseCache(64)
	// The buffer size, DO bit, and CD bit describe how a client wants an answer
	// delivered, not which answer it gets. Every shape below asks the same
	// question and must land on the same entry.
	shapes := []*dns.Msg{
		clientQuery("example.com.", 0, false, false),
		clientQuery("example.com.", 512, false, false),
		clientQuery("example.com.", 1232, false, false),
		clientQuery("example.com.", 1400, false, false),
		clientQuery("example.com.", 4096, false, false),
		clientQuery("example.com.", 1232, true, false),
		clientQuery("example.com.", 1232, false, true),
	}
	cache.Set(shapes[0], positiveResponse(shapes[0], 300), true)
	if cache.Len() != 1 {
		t.Fatalf("Len() = %d after one store, want 1", cache.Len())
	}
	for _, request := range shapes {
		if _, found := cache.Get(request); !found {
			t.Errorf("Get(udp=%d) found = false, want a shared hit", requestUDPSize(request))
		}
		cache.Set(request, positiveResponse(request, 300), true)
	}
	if cache.Len() != 1 {
		t.Fatalf("Len() = %d, want one entry shared by every client shape", cache.Len())
	}
}

func requestUDPSize(request *dns.Msg) uint16 {
	if option := request.IsEdns0(); option != nil {
		return option.UDPSize()
	}
	return 0
}

func signedResponse(request *dns.Msg, ttl uint32) *dns.Msg {
	response := positiveResponse(request, ttl)
	response.Answer = append(response.Answer, &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: ttl},
		TypeCovered: dns.TypeA, Algorithm: 13, Labels: 2, OrigTtl: ttl,
		Inception: uint32(time.Now().Add(-time.Hour).Unix()), Expiration: uint32(time.Now().Add(24 * time.Hour).Unix()),
		SignerName: "example.com.", Signature: "AAAA",
	})
	return response
}

func TestResponseCacheStripsSignaturesForClientsThatDidNotAsk(t *testing.T) {
	t.Parallel()

	cache := NewResponseCache(64)
	populating := clientQuery("example.com.", 1232, true, false)
	cache.Set(populating, signedResponse(populating, 300), true)

	plain := clientQuery("example.com.", 1232, false, false)
	response, found := cache.Get(plain)
	if !found {
		t.Fatal("Get(DO=0) found = false, want a hit on the signed entry")
	}
	for _, record := range response.Answer {
		if record.Header().Rrtype == dns.TypeRRSIG {
			t.Fatal("cached hit handed an RRSIG to a client that did not set DO")
		}
	}

	signing := clientQuery("example.com.", 1232, true, false)
	response, found = cache.Get(signing)
	if !found {
		t.Fatal("Get(DO=1) found = false, want a hit")
	}
	signed := false
	for _, record := range response.Answer {
		if record.Header().Rrtype == dns.TypeRRSIG {
			signed = true
		}
	}
	if !signed {
		t.Fatal("cached hit withheld the RRSIG from a client that set DO")
	}
}

func TestResponseCacheWithholdsUnsignedEntryFromDNSSECClient(t *testing.T) {
	t.Parallel()

	cache := NewResponseCache(64)
	// Stored without signatures, so a client that sets DO must resolve afresh
	// rather than be told this is all there is.
	plain := clientQuery("example.com.", 1232, false, false)
	cache.Set(plain, positiveResponse(plain, 300), false)

	if _, found := cache.Get(clientQuery("example.com.", 1232, true, false)); found {
		t.Fatal("Get(DO=1) found = true on an entry stored without signatures")
	}
	if _, found := cache.Get(clientQuery("example.com.", 1232, false, false)); !found {
		t.Fatal("Get(DO=0) found = false, want the entry still serving the clients it can")
	}
}

func prefetchTestCache(clock *time.Time) *ResponseCache {
	cache := NewResponseCacheWithOptions(64, CacheOptions{
		PrefetchMinTTL: 2, PrefetchAtTTL: 9,
		PrefetchSample: 5 * time.Minute, PrefetchHits: 30,
	})
	cache.now = func() time.Time { return *clock }
	return cache
}

func TestPrefetchCandidatesRenewsPopularEntryWithoutAClientHit(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := prefetchTestCache(&clock)
	request := clientQuery("popular.example.", 1232, false, false)
	cache.Set(request, positiveResponse(request, 60), true)

	// Earn eligibility early in the sample window, then go quiet.
	for range 3 {
		if _, found := cache.Get(request); !found {
			t.Fatal("Get() found = false while the entry was fresh")
		}
		clock = clock.Add(time.Second)
	}

	// Nothing queries the entry again, so the hit-triggered path can never fire.
	clock = clock.Add(52 * time.Second)
	candidates := cache.PrefetchCandidates(10)
	if len(candidates) != 1 {
		t.Fatalf("PrefetchCandidates() = %d entries, want the popular one elected", len(candidates))
	}
	if got := candidates[0].Request.Question[0].Name; got != "popular.example." {
		t.Fatalf("candidate question = %q, want popular.example.", got)
	}
	if again := cache.PrefetchCandidates(10); len(again) != 0 {
		t.Fatalf("PrefetchCandidates() = %d on a second pass, want the election to be exclusive", len(again))
	}
}

func TestPrefetchCandidatesSkipsUnpopularEntry(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := prefetchTestCache(&clock)
	request := clientQuery("quiet.example.", 1232, false, false)
	cache.Set(request, positiveResponse(request, 60), true)
	if _, found := cache.Get(request); !found {
		t.Fatal("Get() found = false while the entry was fresh")
	}

	clock = clock.Add(55 * time.Second)
	if candidates := cache.PrefetchCandidates(10); len(candidates) != 0 {
		t.Fatalf("PrefetchCandidates() = %d, want nothing elected for a single hit", len(candidates))
	}
}

func TestPrefetchSampleSurvivesARefresh(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	cache := prefetchTestCache(&clock)
	request := clientQuery("hot.example.", 1232, false, false)
	cache.Set(request, positiveResponse(request, 60), true)
	for range 3 {
		cache.Get(request)
	}

	clock = clock.Add(55 * time.Second)
	if len(cache.PrefetchCandidates(10)) != 1 {
		t.Fatal("first election found no candidate")
	}
	// The refresh lands. A hot entry must not have to re-earn its eligibility
	// from zero, or prefetching stutters on exactly the entries it exists for.
	cache.Set(request, positiveResponse(request, 60), true)

	clock = clock.Add(55 * time.Second)
	if len(cache.PrefetchCandidates(10)) != 1 {
		t.Fatal("second election found no candidate, want the hit sample carried across the refresh")
	}
}

func TestHandlerMaintenanceStartsAndStopsCleanly(t *testing.T) {
	t.Parallel()

	runtime, err := Compile(testRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	handler.StartMaintenance()
	handler.StartMaintenance() // idempotent

	done := make(chan struct{})
	go func() {
		handler.Close()
		handler.Close() // idempotent
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close() did not return, maintenance goroutine is stuck")
	}
}

func TestHandlerCloseWithoutMaintenanceDoesNotBlock(t *testing.T) {
	t.Parallel()

	runtime, err := Compile(testRuntimeConfig())
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)

	done := make(chan struct{})
	go func() { handler.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close() blocked waiting on a maintenance goroutine that never started")
	}
}

func TestCopyCachedResponseKeepsStoredRecordsIntact(t *testing.T) {
	t.Parallel()
	stored := new(dns.Msg)
	stored.SetQuestion("example.com.", dns.TypeA)
	stored.Rcode = dns.RcodeSuccess
	for _, value := range []string{
		"example.com. 300 IN A 192.0.2.10",
		"example.com. 300 IN AAAA 2001:db8::10",
		`example.com. 300 IN TXT "v=spf1 -all"`,
		"example.com. 300 IN NS ns1.example.com.",
		"ns1.example.com. 300 IN A 192.0.2.53",
	} {
		record, err := dns.NewRR(value)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case strings.Contains(value, " NS "):
			stored.Ns = append(stored.Ns, record)
		case strings.HasPrefix(value, "ns1."):
			stored.Extra = append(stored.Extra, record)
		default:
			stored.Answer = append(stored.Answer, record)
		}
	}
	before := stored.String()

	served := copyCachedResponse(stored)
	if served.Question != nil {
		t.Fatalf("copy question = %v, want it left for prepareCachedResponse", served.Question)
	}
	if len(served.Answer) != 3 || len(served.Ns) != 1 || len(served.Extra) != 1 {
		t.Fatalf("copy sections = %d/%d/%d, want 3/1/1", len(served.Answer), len(served.Ns), len(served.Extra))
	}
	for _, record := range slices.Concat(served.Answer, served.Ns, served.Extra) {
		record.Header().Ttl = 1
	}
	served.Answer = append(served.Answer, served.Extra[0])
	served.Extra = slices.DeleteFunc(served.Extra, func(dns.RR) bool { return true })
	served.Id = 99
	if after := stored.String(); after != before {
		t.Fatalf("stored response changed:\n%s\nwant\n%s", after, before)
	}
}

// A signed answer is held no longer than its first signature lasts, whatever
// its TTL says, and one whose signature already expired is not held at all.
func TestResponseCacheStopsAtSignatureExpiration(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	cache := NewResponseCache(16)
	cache.now = func() time.Time { return clock }

	request := clientQuery("example.com.", 1232, true, false)
	response := signedResponse(request, 3600)
	signature := response.Answer[len(response.Answer)-1].(*dns.RRSIG)
	signature.Expiration = uint32(clock.Add(90 * time.Second).Unix())
	if !cache.Set(request, response, true) {
		t.Fatal("Set() refused a response with 90 seconds of signature left")
	}
	cached, found := cache.Get(request)
	if !found {
		t.Fatal("Get() missed the entry")
	}
	for _, record := range cached.Answer {
		if record.Header().Ttl > 90 {
			t.Fatalf("cached TTL %d outlives the signature's 90 seconds", record.Header().Ttl)
		}
	}
	clock = clock.Add(91 * time.Second)
	if _, found := cache.Get(request); found {
		t.Fatal("Get() served an answer after its signature expired")
	}

	expired := signedResponse(request, 3600)
	expired.Answer[len(expired.Answer)-1].(*dns.RRSIG).Expiration = uint32(clock.Add(-time.Second).Unix())
	if cache.Set(request, expired, true) {
		t.Fatal("Set() kept a response whose signature had already expired")
	}
}

// A question that keeps failing is asked less often each time (RFC 9520
// section 3.2): the cached failure doubles from the failure TTL to five
// minutes, an answer that finally arrives ends the streak, and a failure long
// after the last one starts over.
func TestResponseCacheBacksOffRepeatedFailures(t *testing.T) {
	t.Parallel()
	clock := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	cache := NewResponseCacheWithOptions(16, CacheOptions{FailureTTL: 10})
	cache.now = func() time.Time { return clock }
	request := new(dns.Msg)
	request.SetQuestion("down.example.", dns.TypeA)
	fail := func() uint32 {
		t.Helper()
		if !cache.Set(request, errorResponse(request, dns.RcodeServerFailure), true) {
			t.Fatal("failure was not cached")
		}
		cached, found := cache.Get(request)
		if !found || cached.Rcode != dns.RcodeServerFailure {
			t.Fatalf("cached failure = %v, %v", cached, found)
		}
		lifetime := uint32(0)
		for clock = clock.Add(time.Second); ; clock = clock.Add(time.Second) {
			lifetime++
			if _, found := cache.Get(request); !found {
				return lifetime
			}
		}
	}
	for _, want := range []uint32{10, 20, 40, 80, 160, 300, 300} {
		if got := fail(); got != want {
			t.Fatalf("failure cached for %ds, want %ds", got, want)
		}
	}
	if swept := cache.SweepExpired(); swept != 0 {
		t.Fatalf("sweep dropped %d entries; the streak should outlive the expired failure", swept)
	}
	answer := new(dns.Msg)
	answer.SetReply(request)
	answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "down.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: []byte{192, 0, 2, 1}}}
	cache.Set(request, answer, true)
	clock = clock.Add(time.Second)
	if got := fail(); got != 10 {
		t.Fatalf("failure after an answer cached for %ds, want the streak to start over at 10s", got)
	}
	fail()
	clock = clock.Add(time.Hour)
	if got := fail(); got != 10 {
		t.Fatalf("failure an hour later cached for %ds, want 10s", got)
	}
	if swept := cache.SweepExpired(); swept != 0 {
		t.Fatalf("sweep dropped %d entries inside the streak's memory", swept)
	}
	clock = clock.Add(time.Minute)
	if swept := cache.SweepExpired(); swept != 1 {
		t.Fatalf("sweep dropped %d entries after the streak was forgotten, want 1", swept)
	}
}
