package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/drudge/sable/internal/auth"
	"github.com/drudge/sable/internal/dnsname"
	"github.com/drudge/sable/internal/dnsserver"
	"github.com/drudge/sable/internal/querylog"
	zonemodel "github.com/drudge/sable/internal/zone"
)

type mcpLookupResolver interface {
	Lookup(string, uint16) (dnsserver.LookupResult, error)
}

type mcpCacheNamePurger interface {
	PurgeCacheName(string) int
}

type domainPolicyChecker interface {
	DomainPolicy(name, address, mac string) dnsserver.DomainPolicy
}

type mcpAnswer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

var mcpDNSTools = []mcpTool{
	{
		Name:  "lookup",
		Title: "Look up a name",
		Description: "Resolve a name through Sable the way a device on the network would, and say where the answer " +
			"came from: one of Sable's zones, a local name, blocking, the cache, or upstream. Use it to confirm a " +
			"change took effect. The lookup is not written to the query log.",
		InputSchema: mcpObjectSchema(map[string]any{
			"name": mcpString("Fully qualified name to resolve, for example app.example.com."),
			"type": mcpString("Optional record type. Defaults to A."),
		}, []string{"name"}),
		Annotations: mcpToolAnnotations{Title: "Look up a name", ReadOnlyHint: true, OpenWorldHint: true},
		call:        (*Server).mcpLookup,
		section:     "lookups",
		grant:       "zones.read",
	},
	{
		Name:  "purge_cache",
		Title: "Forget a cached name",
		Description: "Drop every cached answer for one name on this node, so the next lookup asks upstream again. " +
			"Names in Sable's own zones are never cached, so this is only needed for names Sable forwards. Other " +
			"cluster nodes keep their own cache.",
		InputSchema: mcpObjectSchema(map[string]any{
			"name": mcpString("Fully qualified name, for example app.example.com."),
		}, []string{"name"}),
		Annotations: mcpToolAnnotations{Title: "Forget a cached name", IdempotentHint: true},
		call:        (*Server).mcpPurgeCache,
		section:     "lookups",
		grant:       "settings.write",
	},
	{
		Name:  "check_domain",
		Title: "Check whether a domain is blocked",
		Description: "Say whether blocking stops a domain for a device, which rule and block list cause it, " +
			"and whether the domain has its own exact entry among the allowed domains (on_allow_list) or the custom blocked " +
			"domains (on_block_list), apart from any wildcard entry or subscribed block list. Without a device this is the " +
			"answer for a device on the Default rules; with one it follows that device's rule set (rule_set) and any hold, " +
			"and app names the app when the rule set blocks it by app. " +
			"Use it when an app or site will not load.",
		InputSchema: mcpObjectSchema(map[string]any{
			"domain": mcpString("Domain to check, for example ads.example.com."),
			"device": mcpString("Optional device to check for: its name, IP address, or hardware address."),
		}, []string{"domain"}),
		Annotations: mcpToolAnnotations{Title: "Check whether a domain is blocked", ReadOnlyHint: true, IdempotentHint: true},
		call:        (*Server).mcpCheckDomain,
		section:     "blocking",
		grant:       "blocking.read",
	},
	{
		Name:  "allow_domain",
		Title: "Allow a domain",
		Description: "Put a domain on the allow list so no block list stops it, and take it off the block list. " +
			"Use *.example.com to allow every name under a domain.",
		InputSchema: mcpObjectSchema(map[string]any{
			"domain":   mcpString("Domain to allow, for example cdn.example.com or *.example.com."),
			"rule_set": mcpRuleSetArgument,
		}, []string{"domain"}),
		Annotations: mcpToolAnnotations{Title: "Allow a domain", IdempotentHint: true},
		call:        (*Server).mcpAllowDomain,
		section:     "blocking",
		grant:       "blocking.write",
	},
	{
		Name:  "block_domain",
		Title: "Block a domain",
		Description: "Put a domain on the block list, which also blocks every name under it, and take it off " +
			"the allow list.",
		InputSchema: mcpObjectSchema(map[string]any{
			"domain":   mcpString("Domain to block, for example tracker.example.com."),
			"rule_set": mcpRuleSetArgument,
		}, []string{"domain"}),
		Annotations: mcpToolAnnotations{Title: "Block a domain", DestructiveHint: true, IdempotentHint: true},
		call:        (*Server).mcpBlockDomain,
		section:     "blocking",
		grant:       "blocking.write",
	},
	{
		Name:  "block_device",
		Title: "Block everything for a device",
		Description: "Block every domain for one device, except the domains it is allowed and the names Sable answers " +
			"itself, for some minutes, until a time, or until unblock_device ends it. It replaces any block the device " +
			"already has, so it also extends or shortens one. It works even while blocking is paused. Only DNS is " +
			"blocked: a device using another DNS server or a VPN gets past it.",
		InputSchema: mcpObjectSchema(map[string]any{
			"device":  mcpString("The device: its hardware address, its name in Sable, or its IP address. A CIDR network blocks every device on it."),
			"minutes": mcpInteger("How many minutes to block it for. Leave out minutes and until to block it until unblock_device.", 1),
			"until":   mcpString("When to stop blocking it, in RFC 3339 form such as 2026-10-08T20:00:00-04:00. Not with minutes."),
		}, []string{"device"}),
		Annotations: mcpToolAnnotations{Title: "Block everything for a device", DestructiveHint: true, IdempotentHint: true},
		call:        (*Server).mcpBlockDevice,
		section:     "blocking",
		grant:       "blocking.write",
	},
	{
		Name:        "unblock_device",
		Title:       "Stop blocking everything for a device",
		Description: "End a block_device block, so the device's usual blocking applies again.",
		InputSchema: mcpObjectSchema(map[string]any{
			"device": mcpString("The device, named the same way as for block_device."),
		}, []string{"device"}),
		Annotations: mcpToolAnnotations{Title: "Stop blocking everything for a device", IdempotentHint: true},
		call:        (*Server).mcpUnblockDevice,
		section:     "blocking",
		grant:       "blocking.write",
	},
	{
		Name:  "remove_domain_rule",
		Title: "Remove a domain from the allow and block lists",
		Description: "Take a domain off both the allow list and the block list, so block lists alone decide " +
			"what happens to it. It does not unblock a domain a block list names; use allow_domain for that.",
		InputSchema: mcpObjectSchema(map[string]any{
			"domain":   mcpString("Domain exactly as it appears on the list, for example *.example.com."),
			"rule_set": mcpRuleSetArgument,
		}, []string{"domain"}),
		Annotations: mcpToolAnnotations{Title: "Remove a domain from the allow and block lists", DestructiveHint: true, IdempotentHint: true},
		call:        (*Server).mcpRemoveDomainRule,
		section:     "blocking",
		grant:       "blocking.write",
	},
}

// mcpRuleSetArgument narrows a domain rule to one rule set's devices.
var mcpRuleSetArgument = mcpString("Name of a rule set to change only its own lists, which win over everyone's for its devices. Leave out to change the lists that apply to everyone.")

// mcpHasPermission reports whether the caller holds a permission outright,
// not scoped to particular zones.
func (server *Server) mcpHasPermission(request *http.Request, permission string) bool {
	if !server.securityEnabled {
		return true
	}
	principal, _ := request.Context().Value(principalContextKey{}).(auth.Principal)
	return auth.Authorize(principal, permission, "", "")
}

// mcpGranted reports whether the caller holds a tool's grant anywhere. A zone
// grant may cover only some zones, so a zone tool still checks the zone it
// is asked about.
func (server *Server) mcpGranted(request *http.Request, permission string) bool {
	if !server.securityEnabled {
		return true
	}
	principal, _ := request.Context().Value(principalContextKey{}).(auth.Principal)
	return auth.HasPermission(principal, permission)
}

func (server *Server) mcpLookup(request *http.Request, arguments json.RawMessage) (any, error) {
	var input struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if err := decodeMCPArguments(arguments, &input); err != nil {
		return nil, err
	}
	name, err := mcpQuestionName(input.Name)
	if err != nil {
		return nil, err
	}
	recordType := strings.ToUpper(strings.TrimSpace(input.Type))
	if recordType == "" {
		recordType = "A"
	}
	qtype, found := dns.StringToType[recordType]
	if !found {
		return nil, fmt.Errorf("unsupported record type %q", input.Type)
	}
	resolver, ok := server.stats.(mcpLookupResolver)
	if !ok {
		return nil, errors.New("lookups are unavailable on this server")
	}
	// A lookup answers from Sable's own zones, so a token scoped to some
	// zones must not read the others' records through it, directly or across a
	// CNAME or ANAME into another zone.
	question := strings.TrimSuffix(name, ".")
	if err := server.authorizeLookupName(request, question, qtype); err != nil {
		return nil, err
	}
	result, err := resolver.Lookup(name, qtype)
	if err != nil {
		return nil, err
	}
	if err := server.authorizeLookupAnswers(request, question, result.Response.Answer); err != nil {
		return nil, err
	}
	answers := make([]mcpAnswer, 0, len(result.Response.Answer))
	for _, record := range result.Response.Answer {
		header := record.Header()
		answers = append(answers, mcpAnswer{
			Name: strings.TrimSuffix(header.Name, "."), Type: dns.TypeToString[header.Rrtype], TTL: header.Ttl,
			Value: strings.TrimSpace(strings.TrimPrefix(record.String(), header.String())),
		})
	}
	output := map[string]any{
		"name": question, "type": recordType,
		"rcode": dns.RcodeToString[result.Response.Rcode], "source": string(result.Source), "answers": answers,
	}
	if result.Decision.Policy != "" && result.Decision.Policy != querylog.PolicyNotEvaluated {
		output["policy"] = string(result.Decision.Policy)
	}
	if result.Decision.PolicyRule != "" {
		output["policy_rule"] = result.Decision.PolicyRule
	}
	return output, nil
}

func (server *Server) mcpPurgeCache(request *http.Request, arguments json.RawMessage) (any, error) {
	var input struct {
		Name string `json:"name"`
	}
	if err := decodeMCPArguments(arguments, &input); err != nil {
		return nil, err
	}
	// The console and the API hold cache purges to the same permission.
	name, err := mcpQuestionName(input.Name)
	if err != nil {
		return nil, err
	}
	purger, ok := server.stats.(mcpCacheNamePurger)
	if !ok {
		return nil, errors.New("the cache is unavailable on this server")
	}
	removed := purger.PurgeCacheName(name)
	server.logger.Info("cache name purged", "name", name, "removed", removed, "client", requestClientIP(request), "via", "mcp")
	return map[string]any{"name": strings.TrimSuffix(name, "."), "removed": removed}, nil
}

func (server *Server) mcpCheckDomain(request *http.Request, arguments json.RawMessage) (any, error) {
	var input struct {
		Domain string `json:"domain"`
		Device string `json:"device"`
	}
	if err := decodeMCPArguments(arguments, &input); err != nil {
		return nil, err
	}
	check, err := server.checkDomain(request, input.Domain, input.Device)
	if err != nil {
		return nil, err
	}
	output := map[string]any{
		"domain":        check.Domain,
		"blocked":       check.Blocked(),
		"decision":      string(check.Policy.Decision),
		"on_allow_list": check.OnAllowList,
		"on_block_list": check.OnBlockList,
		"explanation":   check.Explanation(func(moment time.Time) string { return moment.Format(time.RFC3339) }),
	}
	if check.Policy.Rule != "" {
		output["rule"] = check.Policy.Rule
	}
	if len(check.Policy.Sources) > 0 {
		output["block_lists"] = check.Policy.Sources
	}
	if check.Zone != "" {
		output["answered_by_zone"] = check.Zone
	}
	if check.Device != "" {
		output["device"] = check.Device
	}
	if check.Policy.RuleSet != "" {
		output["rule_set"] = check.Policy.RuleSet
	}
	if check.Policy.Schedule != "" {
		output["schedule"] = check.Policy.Schedule
	}
	if check.Policy.OwnRule && check.Policy.Decision == querylog.PolicyBlocked {
		if app := ownRuleApp(check.Policy.Rule); app != "" {
			output["app"] = app
		}
	}
	return output, nil
}

// servingZone names the enabled zone that answers a domain before blocking
// is consulted. A zone the operator or token cannot read is not named.
func (server *Server) servingZone(request *http.Request, domain string) string {
	zone, found := server.answeringZone(domain)
	if !found || !server.authorizeZoneRequest(request, auth.PermissionZonesRead, zone) {
		return ""
	}
	return zone.Name
}

// answeringZone finds the enabled zone that answers domain itself: the most
// specific primary, secondary, alias or forwarder zone that holds it. Both
// primary and secondary forwarder zones answer from their own override records
// before forwarding. Stub zones only send queries on.
func (server *Server) answeringZone(domain string) (zonemodel.Zone, bool) {
	var best zonemodel.Zone
	found := false
	for _, current := range server.zones.Current().Zones {
		if current.Disabled || (found && len(current.Name) <= len(best.Name)) ||
			(current.Type != "primary" && current.Type != "secondary" && current.Type != "alias" && !zonemodel.IsForwarderType(current.Type)) {
			continue
		}
		if domain != current.Name && !strings.HasSuffix(domain, "."+current.Name) {
			continue
		}
		best, found = current, true
	}
	return best, found
}

const maxLookupAliasHops = 16

// authorizeLookupName verifies that question (and any local ANAME, CNAME, or
// DNAME chain it expands into) stays inside zones the request's token may read.
func (server *Server) authorizeLookupName(request *http.Request, question string, qtype uint16) error {
	zone, found := server.answeringZone(question)
	if !found {
		return nil
	}
	if !server.authorizeZoneRequest(request, auth.PermissionZonesRead, zone) {
		return fmt.Errorf("%s is in a zone this token cannot read", question)
	}
	includeANAME := qtype == dns.TypeA || qtype == dns.TypeAAAA || qtype == dns.TypeANY
	now := time.Now()
	visited := map[string]struct{}{question: {}}
	queue := []string{question}
	for hops := 0; len(queue) > 0 && hops < maxLookupAliasHops; hops++ {
		current := queue[0]
		queue = queue[1:]
		currentZone, ok := server.answeringZone(current)
		if !ok {
			continue
		}
		for _, target := range zoneAliasTargets(currentZone, current, includeANAME, now) {
			if err := server.authorizeLookupTarget(request, question, target); err != nil {
				return err
			}
			if _, seen := visited[target]; !seen {
				visited[target] = struct{}{}
				queue = append(queue, target)
			}
		}
	}
	return nil
}

// authorizeLookupAnswers refuses a lookup whose chased CNAME, DNAME, or answer
// records crossed into a local zone the request's token cannot read.
func (server *Server) authorizeLookupAnswers(request *http.Request, question string, answers []dns.RR) error {
	for _, record := range answers {
		owner := strings.ToLower(strings.TrimSuffix(record.Header().Name, "."))
		if err := server.authorizeLookupTarget(request, question, owner); err != nil {
			return err
		}
		var target string
		switch typed := record.(type) {
		case *dns.CNAME:
			target = strings.ToLower(strings.TrimSuffix(typed.Target, "."))
		case *dns.DNAME:
			target = strings.ToLower(strings.TrimSuffix(typed.Target, "."))
		}
		if target != "" {
			if err := server.authorizeLookupTarget(request, question, target); err != nil {
				return err
			}
		}
	}
	return nil
}

func (server *Server) authorizeLookupTarget(request *http.Request, question, target string) error {
	if zone, found := server.answeringZone(target); found &&
		!server.authorizeZoneRequest(request, auth.PermissionZonesRead, zone) {
		return fmt.Errorf("%s resolves through a zone this token cannot read", question)
	}
	return nil
}

// zoneAliasTargets returns the normalized target names of active alias records
// (ANAME, CNAME, DNAME) in zone that apply to domain.
func zoneAliasTargets(zone zonemodel.Zone, domain string, includeANAME bool, now time.Time) []string {
	var targets []string
	for _, record := range zone.Records {
		if record.Disabled || (!record.ExpiresAt.IsZero() && !record.ExpiresAt.After(now)) {
			continue
		}
		recordType := strings.ToUpper(strings.TrimSpace(record.Type))
		switch recordType {
		case "ANAME":
			if !includeANAME {
				continue
			}
		case "CNAME", "DNAME":
		default:
			continue
		}
		owner, ok := lookupRecordOwner(zone.Name, record.Name)
		if !ok {
			continue
		}
		target, err := dnsname.Normalize(zonemodel.QualifyRecordValue(zone.Name, recordType, record.Value))
		if err != nil || target == "" {
			continue
		}
		if recordType == "DNAME" {
			suffix := "." + owner
			if !strings.HasSuffix(domain, suffix) {
				continue
			}
			targets = append(targets, strings.TrimSuffix(domain, suffix)+"."+target)
			continue
		}
		if !ownerMatchesDomain(owner, domain) {
			continue
		}
		targets = append(targets, target)
	}
	return targets
}

// lookupRecordOwner resolves a zone record's owner to a lowercase FQDN without
// a trailing dot, matching authoritativeOwner in internal/dnsserver.
func lookupRecordOwner(zoneName, recordName string) (string, bool) {
	recordName = strings.TrimSpace(strings.ToLower(recordName))
	if recordName == "" || recordName == "@" {
		return zoneName, true
	}
	absolute := strings.HasSuffix(recordName, ".")
	normalized, err := dnsname.NormalizeOwner(strings.TrimSuffix(recordName, "."))
	if err != nil {
		return "", false
	}
	if absolute || normalized == zoneName || strings.HasSuffix(normalized, "."+zoneName) {
		return normalized, true
	}
	return normalized + "." + zoneName, true
}

func ownerMatchesDomain(owner, domain string) bool {
	if owner == domain {
		return true
	}
	if !strings.HasPrefix(owner, "*.") {
		return false
	}
	suffix := owner[1:]
	return strings.HasSuffix(domain, suffix) && len(domain) > len(suffix)
}

func (server *Server) mcpAllowDomain(request *http.Request, arguments json.RawMessage) (any, error) {
	return server.mcpChangeDomainRule(request, arguments, server.policyService().Allow)
}

func (server *Server) mcpBlockDomain(request *http.Request, arguments json.RawMessage) (any, error) {
	return server.mcpChangeDomainRule(request, arguments, server.policyService().Block)
}

func (server *Server) mcpRemoveDomainRule(request *http.Request, arguments json.RawMessage) (any, error) {
	return server.mcpChangeDomainRule(request, arguments, server.policyService().RemoveRule)
}

func (server *Server) mcpChangeDomainRule(
	request *http.Request,
	arguments json.RawMessage,
	change func(context.Context, actor, string, string) (domainRuleChange, error),
) (any, error) {
	var input struct {
		Domain  string `json:"domain"`
		RuleSet string `json:"rule_set"`
	}
	if err := decodeMCPArguments(arguments, &input); err != nil {
		return nil, err
	}
	return change(request.Context(), requestActor(request, "mcp"), input.RuleSet, input.Domain)
}

func (server *Server) mcpBlockDevice(request *http.Request, arguments json.RawMessage) (any, error) {
	var input struct {
		Device  string `json:"device"`
		Minutes int    `json:"minutes"`
		Until   string `json:"until"`
	}
	if err := decodeMCPArguments(arguments, &input); err != nil {
		return nil, err
	}
	var until time.Time
	switch {
	case input.Minutes != 0 && input.Until != "":
		return nil, errors.New("give minutes or until, not both")
	case input.Minutes < 0 || input.Minutes > maximumHoldMinutes:
		return nil, fmt.Errorf("minutes must be between 1 and %d", maximumHoldMinutes)
	case input.Minutes > 0:
		until = time.Now().Add(time.Duration(input.Minutes) * time.Minute)
	case input.Until != "":
		parsed, err := time.Parse(time.RFC3339, input.Until)
		if err != nil {
			return nil, errors.New("until must be a time in RFC 3339 form, such as 2026-10-08T20:00:00-04:00")
		}
		until = parsed
	}
	service := server.holdService()
	device, err := service.Device(request.Context(), input.Device)
	if err != nil {
		return nil, err
	}
	return service.Hold(request.Context(), requestActor(request, "mcp"), device, until)
}

func (server *Server) mcpUnblockDevice(request *http.Request, arguments json.RawMessage) (any, error) {
	var input struct {
		Device string `json:"device"`
	}
	if err := decodeMCPArguments(arguments, &input); err != nil {
		return nil, err
	}
	service := server.holdService()
	device, err := service.Device(request.Context(), input.Device)
	if err != nil {
		return nil, err
	}
	return service.End(request.Context(), requestActor(request, "mcp"), device)
}

func mcpQuestionName(value string) (string, error) {
	name := dns.Fqdn(strings.ToLower(strings.TrimSpace(value)))
	if name == "." {
		return "", errors.New("name is required")
	}
	if _, ok := dns.IsDomainName(name); !ok {
		return "", fmt.Errorf("%q is not a valid DNS name", value)
	}
	return name, nil
}
