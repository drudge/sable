package dnsserver

import (
	"context"
	"fmt"
	goruntime "runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestIterativeDSUsesParentAuthority(t *testing.T) {
	t.Parallel()
	for _, cached := range []bool{false, true} {
		for _, name := range []string{"com.", "example.com."} {
			t.Run(fmt.Sprintf("%s/cached=%t", name, cached), func(t *testing.T) {
				runtime := recursiveTestRuntime(t)
				if cached {
					runtime.delegations.set("com", []string{"192.0.2.2:53"}, 300, time.Now())
					runtime.delegations.set("example.com", []string{"192.0.2.3:53"}, 300, time.Now())
				}
				handler := NewHandler(runtime)
				parent := "udp://192.0.2.1:53"
				if name == "example.com." {
					parent = "udp://192.0.2.2:53"
				}
				handler.upstreamExchange = func(_ context.Context, request *dns.Msg, endpoint string, _ time.Duration) (*dns.Msg, error) {
					question := request.Question[0]
					if question.Qtype == dns.TypeNS && question.Name == "com." && endpoint == "udp://192.0.2.1:53" {
						return referralResponse(request, "com.", "a.gtld-servers.net.", "192.0.2.2"), nil
					}
					if question.Qtype != dns.TypeDS || question.Name != name || endpoint != parent {
						return nil, fmt.Errorf("unexpected %s/%s at %s; DS must use %s", question.Name, dns.TypeToString[question.Qtype], endpoint, parent)
					}
					response := new(dns.Msg)
					response.SetReply(request)
					response.Authoritative = true
					record, err := dns.NewRR(name + " 300 IN DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")
					if err != nil {
						t.Fatal(err)
					}
					response.Answer = []dns.RR{record}
					return response, nil
				}
				request := new(dns.Msg)
				request.SetQuestion(name, dns.TypeDS)
				response, err := handler.resolveNetworkWithinTimeout(request, runtime, nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(response.Answer) != 1 || response.Answer[0].Header().Rrtype != dns.TypeDS {
					t.Fatalf("DS answer = %v", response)
				}
			})
		}
	}
}

func TestIterativeFailoverPreservesQueryBudget(t *testing.T) {
	t.Parallel()
	runtime := recursiveTestRuntime(t)
	runtime.timeout = 2 * time.Second
	runtime.retryTimeout = 1500 * time.Millisecond
	runtime.retries = 2
	handler := NewHandler(runtime)
	healthyTried := false
	handler.upstreamExchange = func(ctx context.Context, request *dns.Msg, endpoint string, _ time.Duration) (*dns.Msg, error) {
		if endpoint == "udp://192.0.2.1:53" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		healthyTried = true
		return addressResponse(request, "192.0.2.44"), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), runtime.timeout)
	defer cancel()
	response, err := handler.exchangeIterative(ctx, iterativeQuery("www.example.com.", dns.TypeA), []string{"192.0.2.1:53", "192.0.2.2:53"}, "", runtime, &iterativeBudget{remaining: maximumIterativeQueries})
	if err != nil || !healthyTried {
		t.Fatalf("healthy server tried=%t; resolution error=%v", healthyTried, err)
	}
	if len(response.Answer) != 1 {
		t.Fatalf("answer = %v", response)
	}
}

func TestIterativeDNSSECValidatesWithCachedChildDelegations(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
	root := newValidatorTestKey(t, ".")
	parent := newValidatorTestKey(t, "demo.")
	child := newValidatorTestKey(t, "secure.demo.")
	runtime := recursiveTestRuntime(t)
	runtime.dnssec = validatorWithAnchor(t, root, now)
	runtime.delegations.set("demo", []string{"192.0.2.2:53"}, 300, time.Now())
	runtime.delegations.set("secure.demo", []string{"192.0.2.3:53"}, 300, time.Now())
	responses := validatorChainQueries(t, now, root, parent, child)
	responses[validatorQueryKey("www.secure.demo.", dns.TypeA)] = validatorSignedResponse(t, now, child, "www.secure.demo.", dns.TypeA, "192.0.2.44")
	handler := NewHandler(runtime)
	handler.upstreamExchange = func(_ context.Context, request *dns.Msg, endpoint string, _ time.Duration) (*dns.Msg, error) {
		question := request.Question[0]
		authority := question.Name
		if question.Qtype == dns.TypeDS {
			authority = parentFQDN(authority)
		}
		expected := "udp://192.0.2.1:53"
		if dns.IsSubDomain("secure.demo.", authority) {
			expected = "udp://192.0.2.3:53"
		} else if dns.IsSubDomain("demo.", authority) {
			expected = "udp://192.0.2.2:53"
		}
		if endpoint != expected {
			return nil, fmt.Errorf("%s/%s sent to %s, want %s", question.Name, dns.TypeToString[question.Qtype], endpoint, expected)
		}
		response := responses[validatorQueryKey(question.Name, question.Qtype)]
		if response == nil {
			return nil, fmt.Errorf("unexpected query %v", question)
		}
		return response.Copy(), nil
	}
	request := new(dns.Msg)
	request.SetQuestion("www.secure.demo.", dns.TypeA)
	response, state, err := handler.resolveUpstreamWithinTimeout(request, runtime, nil)
	if err != nil || state != validationSecure {
		t.Fatalf("resolution state=%v error=%v", state, err)
	}
	if len(response.Answer) == 0 {
		t.Fatal("missing answer")
	}
}

// Qualtrics answers zn...-urbanoutfitters.siteintercept.qualtrics.com from a
// wildcard CNAME into qprod2.net, with the NSEC3 that proves no closer name
// exists. Chasing the CNAME kept the alias but dropped that proof, so the
// validator called every such answer bogus (sable#723). A proof that doesn't
// cover the name must still fail.
func TestIterativeDNSSECKeepsTheWildcardProofWhenChasingACNAME(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	root := newValidatorTestKey(t, ".")
	parent := newValidatorTestKey(t, "demo.")
	child := newValidatorTestKey(t, "secure.demo.")
	const name = "tenant.secure.demo."
	nextCloser := dns.HashName(name, dns.SHA1, 0, "")
	alias := func(proofCovers bool) *dns.Msg {
		record := &dns.CNAME{Hdr: dns.RR_Header{Name: "*.secure.demo.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: "edge.demo."}
		signature := signValidatorRRSet(t, now, child, []dns.RR{record})
		record.Hdr.Name, signature.Hdr.Name = name, name
		// The interval runs past the next closer name's hash, or stops just
		// short of it.
		next := strings.Repeat("V", 32)
		if !proofCovers {
			next = nextCloser[:31] + string(nextCloser[31]-1)
		}
		proof := &dns.NSEC3{
			Hdr:  dns.RR_Header{Name: strings.Repeat("0", 32) + ".secure.demo.", Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
			Hash: dns.SHA1, HashLength: 20, NextDomain: next, TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG},
		}
		response := new(dns.Msg)
		response.SetQuestion(name, dns.TypeA)
		response.SetReply(response)
		response.Authoritative = true
		response.Answer = []dns.RR{record, signature}
		response.Ns = []dns.RR{proof, signValidatorRRSet(t, now, child, []dns.RR{proof})}
		return response
	}
	for _, test := range []struct {
		name        string
		proofCovers bool
		want        validationState
	}{
		{name: "proof covers the next closer name", proofCovers: true, want: validationSecure},
		{name: "proof stops short of it", proofCovers: false, want: validationBogus},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			runtime := recursiveTestRuntime(t)
			runtime.dnssec = validatorWithAnchor(t, root, now)
			runtime.delegations.set("demo", []string{"192.0.2.2:53"}, 300, time.Now())
			runtime.delegations.set("secure.demo", []string{"192.0.2.3:53"}, 300, time.Now())
			responses := validatorChainQueries(t, now, root, parent, child)
			responses[validatorQueryKey(name, dns.TypeA)] = alias(test.proofCovers)
			responses[validatorQueryKey("edge.demo.", dns.TypeA)] = validatorSignedResponse(t, now, parent, "edge.demo.", dns.TypeA, "192.0.2.44")
			handler := NewHandler(runtime)
			handler.upstreamExchange = func(_ context.Context, request *dns.Msg, _ string, _ time.Duration) (*dns.Msg, error) {
				question := request.Question[0]
				response := responses[validatorQueryKey(question.Name, question.Qtype)]
				if response == nil {
					return nil, fmt.Errorf("unexpected query %v", question)
				}
				return response.Copy(), nil
			}
			request := new(dns.Msg)
			request.SetQuestion(name, dns.TypeA)
			response, state, err := handler.resolveUpstreamWithinTimeout(request, runtime, nil)
			if state != test.want {
				t.Fatalf("state = %v (error %v), want %v", state, err, test.want)
			}
			if test.want == validationSecure && (len(response.Answer) != 4 || response.Answer[2].String() != "edge.demo.\t300\tIN\tA\t192.0.2.44") {
				t.Fatalf("answer = %v", response.Answer)
			}
		})
	}
}

// fye.com's servers answer www.fye.com with a CNAME to shops.myshopify.com
// and an A record for shops.myshopify.com that points at a parking page.
// They have no say over myshopify.com, so that A record is dropped and the
// target is asked of its own servers, as other resolvers do.
func TestIterativeResolverChasesACNAMEOutOfTheZone(t *testing.T) {
	t.Parallel()
	for _, minimize := range []bool{true, false} {
		t.Run(fmt.Sprintf("minimize=%t", minimize), func(t *testing.T) {
			runtime := recursiveTestRuntime(t)
			runtime.qnameMinimization = minimize
			handler := NewHandler(runtime)
			defer handler.Close()
			parked := func(name string) dns.RR {
				return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: netIP("203.0.113.129")}
			}
			handler.upstreamExchange = func(_ context.Context, request *dns.Msg, endpoint string, _ time.Duration) (*dns.Msg, error) {
				question := request.Question[0]
				switch {
				case endpoint == "udp://192.0.2.1:53" && dns.IsSubDomain("com.", question.Name):
					return referralResponse(request, "com.", "a.gtld-servers.net.", "192.0.2.2"), nil
				case endpoint == "udp://192.0.2.2:53" && dns.IsSubDomain("fye.com.", question.Name):
					return referralResponse(request, "fye.com.", "ns25.worldnic.com.", "192.0.2.3"), nil
				case endpoint == "udp://192.0.2.2:53" && dns.IsSubDomain("myshopify.com.", question.Name):
					return referralResponse(request, "myshopify.com.", "ns1.myshopify.com.", "192.0.2.4"), nil
				case endpoint == "udp://192.0.2.3:53" && question.Name == "www.fye.com." && question.Qtype == dns.TypeA:
					response := new(dns.Msg)
					response.SetReply(request)
					response.Authoritative = true
					response.Answer = []dns.RR{
						&dns.CNAME{Hdr: dns.RR_Header{Name: "www.fye.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: "shops.myshopify.com."},
						parked("shops.myshopify.com."),
					}
					response.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: "myshopify.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300}, Ns: "ns25.worldnic.com."}}
					response.Extra = []dns.RR{parked("ns25.worldnic.com.")}
					return response, nil
				case endpoint == "udp://192.0.2.4:53" && question.Name == "shops.myshopify.com." && question.Qtype == dns.TypeA:
					return addressResponse(request, "192.0.2.74"), nil
				default:
					return nil, fmt.Errorf("unexpected iterative query %s/%s to %s", question.Name, dns.TypeToString[question.Qtype], endpoint)
				}
			}
			request := new(dns.Msg)
			request.SetQuestion("www.fye.com.", dns.TypeA)
			response, err := handler.resolveNetworkWithinTimeout(request, runtime, nil)
			if err != nil {
				t.Fatal(err)
			}
			answer := make([]string, 0, len(response.Answer))
			for _, record := range response.Answer {
				answer = append(answer, record.String())
			}
			want := []string{
				"www.fye.com.\t300\tIN\tCNAME\tshops.myshopify.com.",
				"shops.myshopify.com.\t300\tIN\tA\t192.0.2.74",
			}
			if !slices.Equal(answer, want) {
				t.Fatalf("answer = %v, want %v", answer, want)
			}
			if len(response.Ns) != 0 || len(response.Extra) != 0 {
				t.Fatalf("authority %v, additional %v; want neither from fye.com's servers", response.Ns, response.Extra)
			}
		})
	}
}

// A zone's servers can only refer down, to zones below their own. One that
// claims to know com's name servers is wrong, and believing it would let it
// pick the servers for every name under com.
func TestIterativeResolverRefusesAReferralUpward(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, referTo, wantErr string
	}{
		// The com. NS is out of fye.com's bailiwick, so it is scrubbed
		// before the referral is read and the walk finds nothing to follow.
		{"above the zone", "com.", "neither an answer nor a referral"},
		// A lame server that answers with its own apex NS refers sideways
		// to the zone it already is. With no other server to ask, the walk
		// must stop rather than loop.
		{"to the zone itself", "fye.com.", "referred www.fye.com. upward to fye.com."},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			runtime := recursiveTestRuntime(t)
			runtime.delegations.set("fye.com", []string{"192.0.2.3:53"}, 300, time.Now())
			handler := NewHandler(runtime)
			defer handler.Close()
			var queries atomic.Int32
			handler.upstreamExchange = func(_ context.Context, request *dns.Msg, endpoint string, _ time.Duration) (*dns.Msg, error) {
				queries.Add(1)
				question := request.Question[0]
				if endpoint == "udp://192.0.2.3:53" && question.Name == "www.fye.com." {
					return referralResponse(request, test.referTo, "ns.fye.com.", "192.0.2.3"), nil
				}
				return nil, fmt.Errorf("unexpected iterative query %s/%s to %s", question.Name, dns.TypeToString[question.Qtype], endpoint)
			}
			request := new(dns.Msg)
			request.SetQuestion("www.fye.com.", dns.TypeA)
			_, err := handler.resolveNetworkWithinTimeout(request, runtime, nil)
			if err == nil {
				t.Fatal("an upward referral was followed")
			}
			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("error = %v, want it to mention %q", err, test.wantErr)
			}
			if got := queries.Load(); got != 1 {
				t.Fatalf("sent %d queries, want 1: the walk should stop at the first upward referral", got)
			}
			if zone, servers, found := runtime.delegations.get("www.example.com", time.Now()); found && zone == "com" {
				t.Fatalf("com delegation was taken from fye.com's servers: %v", servers)
			}
		})
	}
}

// Some of a zone's servers can be lame for it: they hold the parent zone, or
// none, and answer with a referral back to the zone or above it. Azure's
// privatelink.msidentity.com, behind login.microsoftonline.com, has such a
// server, and the lookup failed whenever it was asked first (sable#724). A
// lame reply is passed over for the zone's other servers, as BIND and Unbound
// do.
func TestIterativeResolverAsksPastALameServer(t *testing.T) {
	t.Parallel()
	const lame, good = "192.0.2.2:53", "192.0.2.3:53"
	for _, test := range []struct {
		name, referTo string
	}{
		{"to the zone itself", "privatelink.msidentity.com."},
		{"above the zone", "msidentity.com."},
		{"to the root", "."},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			runtime := recursiveTestRuntime(t)
			runtime.delegations.set("microsoftonline.com", []string{"192.0.2.4:53"}, 300, time.Now())
			runtime.delegations.set("privatelink.msidentity.com", []string{lame, good}, 300, time.Now())
			handler := NewHandler(runtime)
			defer handler.Close()
			var lameAsked atomic.Int32
			handler.upstreamExchange = func(_ context.Context, request *dns.Msg, endpoint string, _ time.Duration) (*dns.Msg, error) {
				question := request.Question[0]
				switch {
				case endpoint == "udp://192.0.2.4:53" && question.Name == "login.microsoftonline.com.":
					response := new(dns.Msg)
					response.SetReply(request)
					response.Authoritative = true
					response.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: "ak.privatelink.msidentity.com."}}
					return response, nil
				case endpoint == "udp://"+lame && dns.IsSubDomain("privatelink.msidentity.com.", question.Name):
					lameAsked.Add(1)
					return referralResponse(request, test.referTo, "ns1.msidentity.com.", "192.0.2.2"), nil
				case endpoint == "udp://"+good && question.Name == "ak.privatelink.msidentity.com." && question.Qtype == dns.TypeA:
					return addressResponse(request, "192.0.2.44"), nil
				case endpoint == "udp://"+good && dns.IsSubDomain("privatelink.msidentity.com.", question.Name):
					return noDataResponse(request, "privatelink.msidentity.com."), nil
				}
				return nil, fmt.Errorf("unexpected iterative query %s/%s to %s", question.Name, dns.TypeToString[question.Qtype], endpoint)
			}
			// Servers are taken in turn from a counter every query moves on,
			// so shifting it by one between lookups puts the lame server first
			// for one of them.
			for lookup := range 2 {
				handler.upstreamIndex.Add(uint64(lookup))
				request := new(dns.Msg)
				request.SetQuestion("login.microsoftonline.com.", dns.TypeA)
				response, err := handler.resolveNetworkWithinTimeout(request, runtime, nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(response.Answer) != 2 || response.Answer[1].Header().Rrtype != dns.TypeA {
					t.Fatalf("answer = %v, want the CNAME and its A record", response.Answer)
				}
			}
			if lameAsked.Load() == 0 {
				t.Fatal("the lame server was never asked, so passing over it went untested")
			}
			if zone, servers, _ := runtime.delegations.get("ak.privatelink.msidentity.com", time.Now()); zone != "privatelink.msidentity.com" || !slices.Equal(servers, []string{lame, good}) {
				t.Fatalf("delegation = %s %v, want privatelink.msidentity.com's own servers kept", zone, servers)
			}
		})
	}
}

func TestInZone(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, zone string
		want       bool
	}{
		{"www.fye.com.", "fye.com", true},
		{"fye.com.", "fye.com.", true},
		{"WWW.FYE.COM.", "fye.com", true},
		{"shops.myshopify.com.", "fye.com", false},
		{"notfye.com.", "fye.com", false},
		{"com.", "fye.com", false},
		{`a\.fye.com.`, "fye.com", false},
		{`a\\.fye.com.`, "fye.com", true},
		{"anything.example.", "", true},
		{"anything.example.", ".", true},
	} {
		if got := inZone(test.name, test.zone); got != test.want {
			t.Errorf("inZone(%q, %q) = %t, want %t", test.name, test.zone, got, test.want)
		}
	}
}

// syntis.net, syntis.com and syntis.fr each name all three companies' servers
// and carry glue for only their own. Finding a second server for any of them
// means looking up a server in one of the others, which leads back round the
// circle. Sable used to follow it to the depth limit, starting four lookups
// at every turn: one question for mir01.syntis.net took it to hundreds of
// thousands of goroutines and 6 GB within seconds, and got it killed.
func TestIterativeResolverStopsAtNameServersThatNameEachOther(t *testing.T) {
	t.Parallel()
	nameServers := map[string]string{
		"authns1.syntis.com.": "192.0.2.11",
		"authns2.syntis.net.": "192.0.2.10",
		"authns3.syntis.fr.":  "192.0.2.12",
	}
	zoneOf := func(name string) string {
		for _, zone := range []string{"syntis.net.", "syntis.com.", "syntis.fr."} {
			if dns.IsSubDomain(zone, name) {
				return zone
			}
		}
		return ""
	}
	runtime := recursiveTestRuntime(t)
	runtime.timeout = 3 * time.Second
	handler := NewHandler(runtime)
	defer handler.Close()
	var queries atomic.Int32
	handler.upstreamExchange = func(_ context.Context, request *dns.Msg, endpoint string, _ time.Duration) (*dns.Msg, error) {
		queries.Add(1)
		// Real servers take a while to answer, and meanwhile the other
		// lookups pile up behind the questions in flight.
		time.Sleep(5 * time.Millisecond)
		question := request.Question[0]
		zone := zoneOf(question.Name)
		switch {
		case endpoint == "udp://192.0.2.1:53" && zone != "":
			// The parent names all three servers, with glue only for the
			// one inside the zone it delegates.
			response := new(dns.Msg)
			response.SetReply(request)
			for name, address := range nameServers {
				response.Ns = append(response.Ns, &dns.NS{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300}, Ns: name})
				if zoneOf(name) == zone {
					response.Extra = append(response.Extra, &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: netIP(address)})
				}
			}
			return response, nil
		case endpoint == "udp://192.0.2.1:53":
			return noDataResponse(request, "."), nil
		case question.Qtype == dns.TypeA && nameServers[question.Name] != "":
			return addressResponse(request, nameServers[question.Name]), nil
		case question.Name == "mir01.syntis.net." && question.Qtype == dns.TypeA:
			return addressResponse(request, "192.0.2.44"), nil
		default:
			return noDataResponse(request, zone), nil
		}
	}
	var mostGoroutines atomic.Int64
	done := make(chan struct{})
	go func() {
		for {
			mostGoroutines.Store(max(mostGoroutines.Load(), int64(goruntime.NumGoroutine())))
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	request := new(dns.Msg)
	request.SetQuestion("mir01.syntis.net.", dns.TypeA)
	response, err := handler.resolveNetworkWithinTimeout(request, runtime, nil)
	close(done)
	if err != nil || len(response.Answer) != 1 {
		t.Fatalf("resolveNetwork = %v, %v", response, err)
	}
	if got := queries.Load(); got > maximumIterativeQueries {
		t.Fatalf("sent %d queries, want no more than the budget of %d", got, maximumIterativeQueries)
	}
	if got := mostGoroutines.Load(); got > 500 {
		t.Fatalf("%d goroutines at once, want the name-server lookups to stop at the circle", got)
	}
}

// AT&T's GSLB for sentitlement2.gslb.mobile.att.net answers an HTTPS query
// with an empty NOERROR that has no SOA and no name servers. Every server for
// the zone says the same, so it is the zone's NODATA, not a failure, and an
// iPhone asking for HTTPS records should not get SERVFAIL for it.
func TestIterativeResolverTakesABareEmptyReplyAsNoData(t *testing.T) {
	t.Parallel()
	runtime := recursiveTestRuntime(t)
	runtime.delegations.set("gslb.example", []string{"192.0.2.3:53", "192.0.2.4:53"}, 300, time.Now())
	handler := NewHandler(runtime)
	defer handler.Close()
	var queries atomic.Int32
	handler.upstreamExchange = func(_ context.Context, request *dns.Msg, endpoint string, _ time.Duration) (*dns.Msg, error) {
		queries.Add(1)
		question := request.Question[0]
		if question.Name == "app.gslb.example." && question.Qtype == dns.TypeHTTPS {
			response := new(dns.Msg)
			response.SetReply(request)
			return response, nil
		}
		return nil, fmt.Errorf("unexpected iterative query %s/%s to %s", question.Name, dns.TypeToString[question.Qtype], endpoint)
	}
	request := new(dns.Msg)
	request.SetQuestion("app.gslb.example.", dns.TypeHTTPS)
	response, err := handler.resolveNetworkWithinTimeout(request, runtime, nil)
	if err != nil {
		t.Fatalf("bare empty reply failed the lookup: %v", err)
	}
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("response = %s with %d answers, want NOERROR with none", dns.RcodeToString[response.Rcode], len(response.Answer))
	}
	if got := queries.Load(); got != 2 {
		t.Fatalf("sent %d queries, want 2: the zone's other server is asked before the reply is believed", got)
	}
}
