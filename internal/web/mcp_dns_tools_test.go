package web

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/drudge/sable/internal/auth"
	blockcompiler "github.com/drudge/sable/internal/blocking"
	"github.com/drudge/sable/internal/dnsserver"
	"github.com/drudge/sable/internal/querylog"
	zonemodel "github.com/drudge/sable/internal/zone"
)

// mcpTestStats stands in for the DNS handler: tracker.example is blocked by a
// list, and every lookup answers 192.0.2.99 from upstream.
type mcpTestStats struct{ testStats }

func (mcpTestStats) Lookup(name string, recordType uint16) (dnsserver.LookupResult, error) {
	response := new(dns.Msg)
	response.SetQuestion(name, recordType)
	response.Response = true
	response.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 42}, A: net.ParseIP("192.0.2.99"),
	}}
	return dnsserver.LookupResult{Response: response, Source: querylog.SourceUpstream,
		Decision: querylog.Decision{Policy: querylog.PolicyNoMatch}}, nil
}

func (mcpTestStats) PurgeCacheName(string) int { return 2 }

func (mcpTestStats) DomainPolicy(name, address, mac string) dnsserver.DomainPolicy {
	// The device at 192.0.2.4 is in Kids, which blocks TikTok by app.
	if address == "192.0.2.4" && name == "tiktokcdn.com" {
		return dnsserver.DomainPolicy{Decision: querylog.PolicyBlocked, Rule: name, RuleSet: "Kids", OwnRule: true}
	}
	if name == "tracker.example" || strings.HasSuffix(name, ".tracker.example") {
		return dnsserver.DomainPolicy{Decision: querylog.PolicyBlocked, Rule: "tracker.example", Sources: []string{"Hagezi Pro"}}
	}
	if name == "pixel.custom.example" {
		return dnsserver.DomainPolicy{Decision: querylog.PolicyBlocked, Rule: name, Sources: []string{blockcompiler.CustomSourceName, "Hagezi Pro"}}
	}
	return dnsserver.DomainPolicy{Decision: querylog.PolicyNoMatch}
}

func TestMCPLookupAndCache(t *testing.T) {
	t.Parallel()
	server, _ := newMCPTestServer(t)

	answer, failure := callMCPToolForTest(t, server, "sable_pat_reader", "lookup", map[string]any{"name": "App.Example.com"})
	answers, _ := answer["answers"].([]any)
	if failure != "" || answer["source"] != "upstream" || len(answers) != 1 {
		t.Fatalf("lookup = %v %q", answer, failure)
	}
	if first := answers[0].(map[string]any); first["value"] != "192.0.2.99" || first["name"] != "app.example.com" || first["ttl"] != float64(42) {
		t.Fatalf("answer = %v", first)
	}
	// A token that only reads metrics may not use Sable as a resolver.
	if _, failure := callMCPToolForTest(t, server, "sable_pat_metrics", "lookup", map[string]any{"name": "example.com"}); !strings.Contains(failure, "zones.read") {
		t.Fatalf("metrics token lookup = %q", failure)
	}
	if _, failure := callMCPToolForTest(t, server, "sable_pat_reader", "lookup", map[string]any{"name": "example.com", "type": "BOGUS"}); !strings.Contains(failure, "unsupported") {
		t.Fatalf("bad type failure = %q", failure)
	}
	// A token scoped to example.test reads its own zone through lookup, but
	// not other.test's records.
	if _, failure := callMCPToolForTest(t, server, "sable_pat_reader", "lookup", map[string]any{"name": "www.example.test"}); failure != "" {
		t.Fatalf("lookup in the token's own zone = %q", failure)
	}
	for _, name := range []string{"www.other.test", "other.test", "deep.www.secondary.test"} {
		if _, failure := callMCPToolForTest(t, server, "sable_pat_reader", "lookup", map[string]any{"name": name}); !strings.Contains(failure, "cannot read") {
			t.Fatalf("scoped lookup of %s = %q, want refused", name, failure)
		}
	}
	if _, failure := callMCPToolForTest(t, server, "sable_pat_admin", "lookup", map[string]any{"name": "www.other.test"}); failure != "" {
		t.Fatalf("admin lookup = %q", failure)
	}

	purged, failure := callMCPToolForTest(t, server, "sable_pat_admin", "purge_cache", map[string]any{"name": "app.example.com"})
	if failure != "" || purged["removed"] != float64(2) {
		t.Fatalf("purge_cache = %v %q", purged, failure)
	}
	if _, failure := callMCPToolForTest(t, server, "sable_pat_scoped", "purge_cache", map[string]any{"name": "app.example.com"}); !strings.Contains(failure, "settings.write") {
		t.Fatalf("scoped purge = %q", failure)
	}
}

func TestMCPCheckDomain(t *testing.T) {
	t.Parallel()
	server, _ := newMCPTestServer(t)

	blocked, failure := callMCPToolForTest(t, server, "sable_pat_blocking", "check_domain", map[string]any{"domain": "cdn.tracker.example."})
	if failure != "" || blocked["blocked"] != true || blocked["rule"] != "tracker.example" || !strings.Contains(blocked["explanation"].(string), "Hagezi Pro") {
		t.Fatalf("blocked check = %v %q", blocked, failure)
	}
	open, failure := callMCPToolForTest(t, server, "sable_pat_blocking", "check_domain", map[string]any{"domain": "example.org"})
	if failure != "" || open["blocked"] != false || open["explanation"] != "Nothing blocks this domain." {
		t.Fatalf("open check = %v %q", open, failure)
	}
	zoned, failure := callMCPToolForTest(t, server, "sable_pat_admin", "check_domain", map[string]any{"domain": "www.example.test"})
	if failure != "" || zoned["answered_by_zone"] != "example.test" {
		t.Fatalf("zone check = %v %q", zoned, failure)
	}
	kids, failure := callMCPToolForTest(t, server, "sable_pat_blocking", "check_domain", map[string]any{"domain": "tiktokcdn.com", "device": "192.0.2.4"})
	if failure != "" || kids["blocked"] != true || kids["rule_set"] != "Kids" || kids["app"] != "TikTok" || kids["device"] == nil ||
		kids["explanation"] != "Blocked because the Kids rule set blocks TikTok, and tiktokcdn.com is one of its domains." {
		t.Fatalf("device check = %v %q", kids, failure)
	}
	if typical, _ := callMCPToolForTest(t, server, "sable_pat_blocking", "check_domain", map[string]any{"domain": "tiktokcdn.com"}); typical["blocked"] != false || typical["rule_set"] != nil {
		t.Fatalf("typical device check = %v", typical)
	}
	if _, failure := callMCPToolForTest(t, server, "sable_pat_blocking", "check_domain", map[string]any{"domain": "tiktokcdn.com", "device": "nobody"}); !strings.Contains(failure, "device must be") {
		t.Fatalf("unknown device check = %q", failure)
	}
	if _, failure := callMCPToolForTest(t, server, "sable_pat_scoped", "check_domain", map[string]any{"domain": "example.org"}); !strings.Contains(failure, "blocking.read") {
		t.Fatalf("scoped check = %q", failure)
	}
}

func TestMCPDomainRules(t *testing.T) {
	t.Parallel()
	server, configuration := newMCPTestServer(t)
	const token = "sable_pat_blocking"
	change := func(tool, domain string) map[string]any {
		t.Helper()
		result, failure := callMCPToolForTest(t, server, token, tool, map[string]any{"domain": domain})
		if failure != "" {
			t.Fatalf("%s(%s) failed: %s", tool, domain, failure)
		}
		return result
	}

	if result := change("allow_domain", "Shop.Example."); result["changed"] != true || result["domain"] != "shop.example" {
		t.Fatalf("allow = %v", result)
	}
	revision := configuration.snapshot.Revision
	if result := change("allow_domain", "shop.example"); result["changed"] != false || configuration.snapshot.Revision != revision {
		t.Fatalf("repeated allow = %v, revision %d -> %d", result, revision, configuration.snapshot.Revision)
	}
	// The lists' rules are tested on the policy service; this checks the
	// tools reach it.
	if result := change("block_domain", "shop.example"); result["changed"] != true || !strings.Contains(result["message"].(string), "allow list") {
		t.Fatalf("block = %v", result)
	}
	if result := change("remove_domain_rule", "shop.example"); result["changed"] != true {
		t.Fatalf("remove = %v", result)
	}
	if _, failure := callMCPToolForTest(t, server, token, "block_domain", map[string]any{"domain": "x.example", "rule_set": "Nope"}); !strings.Contains(failure, "There is no rule set called Nope.") {
		t.Fatalf("block for an unknown rule set = %q", failure)
	}

	if _, failure := callMCPToolForTest(t, server, "sable_pat_reader", "block_domain", map[string]any{"domain": "x.example"}); !strings.Contains(failure, "blocking.write") {
		t.Fatalf("reader block = %q", failure)
	}
	server.SetClusterController(testReplicaClusterController{})
	if _, failure := callMCPToolForTest(t, server, token, "block_domain", map[string]any{"domain": "x.example"}); failure != replicaWriteMessage {
		t.Fatalf("replica block = %q", failure)
	}
	if _, failure := callMCPToolForTest(t, server, token, "check_domain", map[string]any{"domain": "x.example"}); failure != "" {
		t.Fatalf("replica check failed: %s", failure)
	}
}

// Gemini's third review: a forwarder zone answers from its own override
// records before it forwards, but lookup's zone check skipped forwarder
// zones, so a token scoped to another zone read those records.
func TestMCPLookupHoldsForwarderZonesToTheirScope(t *testing.T) {
	t.Parallel()
	server, configuration := newMCPTestServer(t)
	forwarder := mcpTestZone("zone-forwarder", "corp.test", "forwarder")
	secondaryForwarder := mcpTestZone("zone-secondary-forwarder", "branch.test", "secondary_forwarder")
	configuration.zoneSnapshot.Zones = append(configuration.zoneSnapshot.Zones, forwarder, secondaryForwarder)
	for _, name := range []string{"www.corp.test", "www.branch.test"} {
		if _, failure := callMCPToolForTest(t, server, "sable_pat_reader", "lookup", map[string]any{"name": name}); !strings.Contains(failure, "cannot read") {
			t.Fatalf("scoped lookup of %s = %q, want refused", name, failure)
		}
	}
}

type crossZoneCNAMELookupStats struct{ mcpTestStats }

func (crossZoneCNAMELookupStats) Lookup(name string, recordType uint16) (dnsserver.LookupResult, error) {
	response := new(dns.Msg)
	response.SetQuestion(name, recordType)
	response.Response = true
	response.Answer = []dns.RR{
		&dns.CNAME{
			Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: "secret.other.test.",
		},
		&dns.A{
			Hdr: dns.RR_Header{Name: "secret.other.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.55"),
		},
	}
	return dnsserver.LookupResult{Response: response, Source: querylog.SourceAuthoritative}, nil
}

// A token scoped to example.test must not read records from other.test by
// chasing a CNAME or expanding an ANAME from example.test into other.test.
func TestMCPLookupRefusesCrossZoneCNAMEAndANAME(t *testing.T) {
	t.Parallel()
	server, configuration := newMCPTestServer(t)
	server.stats = crossZoneCNAMELookupStats{}

	if _, failure := callMCPToolForTest(t, server, "sable_pat_reader", "lookup", map[string]any{"name": "alias.example.test"}); !strings.Contains(failure, "cannot read") {
		t.Fatalf("cross-zone CNAME lookup = %q, want refused", failure)
	}
	if _, failure := callMCPToolForTest(t, server, "sable_pat_admin", "lookup", map[string]any{"name": "alias.example.test"}); failure != "" {
		t.Fatalf("admin cross-zone CNAME lookup = %q", failure)
	}

	server.stats = mcpTestStats{}
	for index := range configuration.zoneSnapshot.Zones {
		if configuration.zoneSnapshot.Zones[index].Name == "example.test" {
			configuration.zoneSnapshot.Zones[index].Records = append(configuration.zoneSnapshot.Zones[index].Records,
				zonemodel.Record{Name: "apexalias", Type: "ANAME", TTL: 60, Value: "secret.other.test."},
				zonemodel.Record{Name: "example.test.", Type: "ANAME", TTL: 60, Value: "secret.other.test."},
				zonemodel.Record{Name: "full.example.test.", Type: "ANAME", TTL: 60, Value: "secret.other.test."},
				zonemodel.Record{Name: "fullnodot.example.test", Type: "ANAME", TTL: 60, Value: "secret.other.test."},
				zonemodel.Record{Name: "*.wild.example.test.", Type: "ANAME", TTL: 60, Value: "secret.other.test."},
				zonemodel.Record{Name: "chain.example.test.", Type: "ANAME", TTL: 60, Value: "hop.example.test."},
				zonemodel.Record{Name: "hop.example.test.", Type: "CNAME", TTL: 60, Value: "secret.other.test."},
			)
		}
	}
	for _, name := range []string{
		"apexalias.example.test",
		"example.test",
		"full.example.test",
		"fullnodot.example.test",
		"sub.wild.example.test",
		"chain.example.test",
	} {
		if _, failure := callMCPToolForTest(t, server, "sable_pat_reader", "lookup", map[string]any{"name": name}); !strings.Contains(failure, "cannot read") {
			t.Fatalf("cross-zone ANAME lookup of %s = %q, want refused", name, failure)
		}
		if _, failure := callMCPToolForTest(t, server, "sable_pat_admin", "lookup", map[string]any{"name": name}); failure != "" {
			t.Fatalf("admin cross-zone ANAME lookup of %s = %q", name, failure)
		}
	}
}

// Gemini's third review: these answered 404 for a zone that doesn't exist and
// 403 for one the account can't read, so a scoped account could list every
// zone by probing names. Both are 404 now.
func TestZoneEndpointsDoNotRevealZonesTheAccountCannotRead(t *testing.T) {
	t.Parallel()
	server, _ := newMCPTestServer(t)
	scoped := auth.Principal{UserID: 2, Username: "reader", Grants: []auth.Grant{
		{Permission: auth.PermissionZonesRead, ResourceType: auth.ResourceZone, ResourceID: "zone-example"},
		{Permission: auth.PermissionZonesExport, ResourceType: auth.ResourceZone, ResourceID: "zone-example"},
	}}
	for path, handler := range map[string]http.HandlerFunc{
		"/api/v1/zones/export?zone=":     server.exportZone,
		"/api/v1/zones/ds?zone=":         server.zoneDS,
		"/api/v1/zones/dnssec?zone=":     server.zoneDNSSECStatus,
		"/api/v1/zones/conversion?zone=": server.reviewZoneConversion,
	} {
		statuses := map[string]int{}
		for _, zone := range []string{"other.test", "missing.test"} {
			request := httptest.NewRequest(http.MethodGet, "http://dns.example.test"+path+zone, nil)
			request = request.WithContext(context.WithValue(request.Context(), principalContextKey{}, scoped))
			response := httptest.NewRecorder()
			handler(response, request)
			statuses[zone] = response.Code
		}
		if statuses["other.test"] != statuses["missing.test"] {
			t.Errorf("%s: unreadable zone %d, missing zone %d; want the same", path, statuses["other.test"], statuses["missing.test"])
		}
	}
}
