package dnsserver

import (
	"strings"

	"github.com/miekg/dns"

	"github.com/drudge/sable/internal/querylog"
)

// The servers each provider runs for its restricted results. Pointing a
// provider's own names at them, with a CNAME, is how Google, Microsoft and
// DuckDuckGo document enforcing SafeSearch for a network, and how Google
// documents YouTube's Restricted Mode.
const (
	googleSafeSearch        = "forcesafesearch.google.com"
	bingSafeSearch          = "strict.bing.com"
	duckDuckGoSafeSearch    = "safe.duckduckgo.com"
	YouTubeRestrictedServer = "restrict.youtube.com"
)

var safeSearchHosts = map[string]string{
	"bing.com": bingSafeSearch, "www.bing.com": bingSafeSearch,
	"duckduckgo.com": duckDuckGoSafeSearch, "www.duckduckgo.com": duckDuckGoSafeSearch,
	"start.duckduckgo.com": duckDuckGoSafeSearch,
}

// youTubeHosts are the names Google lists for Restricted Mode by DNS: the
// web, mobile web, the apps' API, and embedded players.
var youTubeHosts = map[string]struct{}{
	"www.youtube.com": {}, "m.youtube.com": {}, "youtubei.googleapis.com": {},
	"youtube.googleapis.com": {}, "www.youtube-nocookie.com": {},
}

// restrictedTarget returns the restricted server name should be pointed at
// for the set's clients, or "".
func (set *ruleSet) restrictedTarget(name string) string {
	if set == nil || (!set.safeSearch && !set.youTubeRestricted) {
		return ""
	}
	name = normalizeName(name)
	if set.youTubeRestricted {
		if _, found := youTubeHosts[name]; found {
			return YouTubeRestrictedServer
		}
	}
	if set.safeSearch {
		if target, found := safeSearchHosts[name]; found {
			return target
		}
		if googleSearchHost(name) {
			return googleSafeSearch
		}
	}
	return ""
}

// googleSearchHost reports whether name is Google Search in one of its
// country domains: google.com, www.google.de, google.co.uk, google.com.au.
// Other Google names, like mail.google.com, are left alone.
func googleSearchHost(name string) bool {
	rest, found := strings.CutPrefix(strings.TrimPrefix(name, "www."), "google.")
	if !found || rest == "" {
		return false
	}
	labels := strings.Split(rest, ".")
	switch len(labels) {
	case 1:
		return true
	case 2:
		return (labels[0] == "co" || labels[0] == "com") && len(labels[1]) == 2
	default:
		return false
	}
}

// resolveRestricted answers request with a CNAME to the restricted server
// the policy names, followed by that server's own answer, the way the
// providers ask for it. The answer is the client's alone and isn't cached
// under the original name, since other clients may not be restricted.
func (handler *Handler) resolveRestricted(request *dns.Msg, policy DomainPolicy, runtime *Runtime, clientIP string) resolution {
	target := dns.Fqdn(policy.Rule)
	targetRequest := request.Copy()
	targetRequest.Question[0].Name = target
	result := handler.resolveRequest(targetRequest, questionName(targetRequest), runtime, clientIP, true)
	if result.response == nil {
		result.response = errorResponse(targetRequest, fallbackErrorCode)
	}
	response := new(dns.Msg)
	response.SetReply(request)
	response.RecursionAvailable = true
	response.Rcode = result.response.Rcode
	ttl := uint32(300)
	for _, record := range result.response.Answer {
		ttl = min(ttl, record.Header().Ttl)
	}
	response.Answer = append([]dns.RR{&dns.CNAME{
		Hdr:    dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
		Target: target,
	}}, result.response.Answer...)
	response.Ns = result.response.Ns
	result.response = response
	policy.record(&result.decision)
	return result
}

// restrictedPolicy reports whether the policy points the name at a
// restricted server.
func restrictedPolicy(policy DomainPolicy) bool {
	return policy.Decision == querylog.PolicyRestricted
}
