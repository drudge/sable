package dnsserver

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/drudge/sable/internal/querylog"
)

func TestGoogleSearchHostTakesCountryDomainsOnly(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"google.com": true, "www.google.com": true, "www.google.de": true, "google.co.uk": true,
		"www.google.com.au": true, "google.cat": true,
		"mail.google.com": false, "google.example.com": false, "notgoogle.com": false,
		"google.co.evil.com": false, "google.": false, "www.google.co.uk.example": false,
	} {
		if got := googleSearchHost(name); got != want {
			t.Errorf("googleSearchHost(%q) = %t, want %t", name, got, want)
		}
	}
}

func restrictionsTestConfig() RuntimeConfig {
	configuration := testRuntimeConfig()
	configuration.Blocking = true
	configuration.RuleSets = []RuleSetPolicy{
		{Name: "Kids", RestrictedApps: []string{"bing", "duckduckgo", "google-search", "youtube"}, Clients: []string{"192.0.2.0/24"}},
		{Name: "Teens", RestrictedApps: []string{"bing", "google-search"}, Domains: []string{"www.bing.com"}, Clients: []string{"198.51.100.0/24"}},
		{Name: "Guests", Off: true, RestrictedApps: []string{"google-search"}, Clients: []string{"203.0.113.0/24"}},
	}
	return configuration
}

// Restrictions follow the rule set's restricted apps: Kids restrict all
// four, Teens only Google and Bing, where their own block on Bing still
// wins, a set with blocking off gets none, and nobody else is touched.
func TestRuleSetRestrictionsPointNamesAtRestrictedServers(t *testing.T) {
	t.Parallel()
	runtime, err := Compile(restrictionsTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		client, query string
		decision      querylog.PolicyDecision
		rule          string
	}{
		{"192.0.2.4", "www.google.com", querylog.PolicyRestricted, googleSafeSearch},
		{"192.0.2.4", "WWW.Google.co.uk.", querylog.PolicyRestricted, googleSafeSearch},
		{"192.0.2.4", "www.bing.com", querylog.PolicyRestricted, bingSafeSearch},
		{"192.0.2.4", "duckduckgo.com", querylog.PolicyRestricted, duckDuckGoSafeSearch},
		{"192.0.2.4", "youtubei.googleapis.com", querylog.PolicyRestricted, YouTubeRestrictedServer},
		{"192.0.2.4", "mail.google.com", querylog.PolicyNoMatch, ""},
		{"198.51.100.4", "www.google.com", querylog.PolicyRestricted, googleSafeSearch},
		{"198.51.100.4", "www.youtube.com", querylog.PolicyNoMatch, ""},
		{"198.51.100.4", "duckduckgo.com", querylog.PolicyNoMatch, ""},
		{"198.51.100.4", "www.bing.com", querylog.PolicyBlocked, "www.bing.com"},
		{"203.0.113.4", "www.google.com", querylog.PolicyClientBypass, ""},
		{"10.0.0.1", "www.google.com", querylog.PolicyNoMatch, ""},
	} {
		policy := runtime.policyDecision(test.query, test.client, nil, false)
		if policy.Decision != test.decision || policy.Rule != test.rule {
			t.Errorf("%s asking %s: %q %q, want %q %q", test.client, test.query, policy.Decision, policy.Rule, test.decision, test.rule)
		}
	}
}

// A restricted name is answered with a CNAME to the provider's restricted
// server and that server's addresses, as the providers document. The answer
// stays out of the cache under the original name, so another client asking
// for it gets the real thing.
func TestRestrictedNameIsAnsweredWithACNAMEToItsServer(t *testing.T) {
	t.Parallel()
	runtime, err := Compile(restrictionsTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(runtime)
	defer handler.Close()
	var mu sync.Mutex
	var asked []string
	handler.upstreamExchange = func(_ context.Context, request *dns.Msg, _ string, _ time.Duration) (*dns.Msg, error) {
		mu.Lock()
		asked = append(asked, request.Question[0].Name)
		mu.Unlock()
		if request.Question[0].Name == "restrict.youtube.com." {
			return addressResponse(request, "216.239.38.120"), nil
		}
		return addressResponse(request, "142.250.0.1"), nil
	}
	request := new(dns.Msg)
	request.SetQuestion("www.youtube.com.", dns.TypeA)
	result := handler.resolveForClient(request.Copy(), runtime, "192.0.2.4")
	answer := result.response.Answer
	if len(answer) != 2 {
		t.Fatalf("answer = %v, want a CNAME and an address", answer)
	}
	cname, isCNAME := answer[0].(*dns.CNAME)
	address, isA := answer[1].(*dns.A)
	if !isCNAME || cname.Hdr.Name != "www.youtube.com." || cname.Target != "restrict.youtube.com." ||
		!isA || address.A.String() != "216.239.38.120" {
		t.Fatalf("answer = %v, want www.youtube.com CNAME restrict.youtube.com and its address", answer)
	}
	if result.decision.Policy != querylog.PolicyRestricted || result.decision.RuleSet != "Kids" {
		t.Fatalf("decision = %+v, want restricted by Kids", result.decision)
	}
	other := handler.resolveForClient(request.Copy(), runtime, "10.0.0.1")
	if len(other.response.Answer) != 1 || other.response.Answer[0].(*dns.A).A.String() != "142.250.0.1" {
		t.Fatalf("unrestricted client got %v, want YouTube's own address", other.response.Answer)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2 || asked[0] != "restrict.youtube.com." || asked[1] != "www.youtube.com." {
		t.Fatalf("asked upstream for %v", asked)
	}
}
