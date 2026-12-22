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

// restriction names the app a host belongs to and the restricted server it
// is pointed at.
type restriction struct{ app, target string }

// restrictedHosts are the names each provider lists for enforcing its
// restricted mode by DNS. For YouTube that is the web, mobile web, the apps'
// API, and embedded players. Google Search's country domains are matched by
// googleSearchHost instead.
var restrictedHosts = map[string]restriction{
	"bing.com": {"bing", bingSafeSearch}, "www.bing.com": {"bing", bingSafeSearch},
	"duckduckgo.com": {"duckduckgo", duckDuckGoSafeSearch}, "www.duckduckgo.com": {"duckduckgo", duckDuckGoSafeSearch},
	"start.duckduckgo.com":     {"duckduckgo", duckDuckGoSafeSearch},
	"www.youtube.com":          {"youtube", YouTubeRestrictedServer},
	"m.youtube.com":            {"youtube", YouTubeRestrictedServer},
	"youtubei.googleapis.com":  {"youtube", YouTubeRestrictedServer},
	"youtube.googleapis.com":   {"youtube", YouTubeRestrictedServer},
	"www.youtube-nocookie.com": {"youtube", YouTubeRestrictedServer},
}

// restrictedTarget returns the restricted server name should be pointed at
// for the set's clients, or "".
func (set *ruleSet) restrictedTarget(name string) string {
	if set == nil || len(set.restricted) == 0 {
		return ""
	}
	name = normalizeName(name)
	match, found := restrictedHosts[name]
	if !found && googleSearchHost(name) {
		match, found = restriction{"google-search", googleSafeSearch}, true
	}
	if _, on := set.restricted[match.app]; !found || !on {
		return ""
	}
	return match.target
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
