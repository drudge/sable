package pages

import (
	"context"
	"strings"
	"testing"

	"github.com/a-h/templ"
)

// Testing the provider shows its answer in green when it answered and in red
// when it did not, like other results in the console.
func TestSSOCheckResultIsGreenOrRed(t *testing.T) {
	answered := render(t, SSOCard(SSOAppView{Configured: true, Enabled: true, SecretStored: true, Check: SSOCheckView{Ran: true, Reachable: true}}))
	if !strings.Contains(answered, `<div class="unifi-status success">`) || !strings.Contains(answered, "The provider answered") {
		t.Errorf("a provider that answered is not shown as a success: %s", answered)
	}
	failed := render(t, SSOCard(SSOAppView{Configured: true, Enabled: true, SecretStored: true, Check: SSOCheckView{Ran: true, Error: "connection refused"}}))
	if !strings.Contains(failed, `<div class="unifi-status error">`) || !strings.Contains(failed, "Could not reach the provider") {
		t.Errorf("a provider that did not answer is not shown as an error: %s", failed)
	}
}

// The setup wizard's answer from the provider is a success too, and creating
// the MCP group says it worked in green as failing to says so in red.
func TestSetupResultsAreGreenOrRed(t *testing.T) {
	probe := render(t, SSOWizardClaimsStep(SSOWizardView{Probe: SSOProbeView{Ran: true, Issuer: "https://id.example.test"}}))
	if !strings.Contains(probe, `<div class="unifi-status success">`) {
		t.Errorf("the provider's answer in the wizard is not a success: %s", probe)
	}
	created := render(t, MCPAccessGroup(MCPGroupView{Result: "Created MCP Server and added you to it.", ResultOK: true}))
	if !strings.Contains(created, `<div class="unifi-status success">`) {
		t.Errorf("a created group is not shown as a success: %s", created)
	}
	failed := render(t, MCPAccessGroup(MCPGroupView{Result: "A group with that name already exists."}))
	if !strings.Contains(failed, `<div class="unifi-status error">`) {
		t.Errorf("a group that could not be created is not shown as an error: %s", failed)
	}
}

// The MCP server's two security warnings look the same on its card and in
// its setup wizard: amber, since nothing has failed.
func TestMCPSecurityWarningsAreAmber(t *testing.T) {
	for name, view := range map[string]MCPAppView{
		"sign-in off": {Configured: true, Enabled: true, SecurityDisabled: true},
		"not https":   {Configured: true, Enabled: true, Address: "http://sable.example.test/mcp"},
	} {
		for place, markup := range map[string]string{"card": render(t, MCPCard(view)), "wizard": render(t, MCPSetupDialog(view))} {
			if !strings.Contains(markup, `<div class="unifi-status warning">`) || strings.Contains(markup, `<div class="unifi-status error">`) {
				t.Errorf("%s: the %s does not show an amber warning", name, place)
			}
		}
	}
}

func TestSSOReadOnlyCardOmitsAdministrationActions(t *testing.T) {
	for _, configured := range []bool{false, true} {
		markup := render(t, SSOCard(SSOAppView{Configured: configured, Enabled: true}))
		for _, control := range []string{"setup=sso", "hx-post=", "remove-sso-dialog"} {
			if strings.Contains(markup, control) {
				t.Errorf("read-only SSO card contains %q", control)
			}
		}
	}
}

// The setup wizards are control-plane writes, so a replica has to show them as
// unavailable. They are opened by links rather than submitted as forms, and the
// console's read-only pass only finds a link through this marker, so without it
// a replica offers Edit Setup and then refuses the save.
func TestIntegrationSetupLaunchersAreMarkedPrimaryOnly(t *testing.T) {
	tests := []struct {
		name   string
		render func() string
		target string
	}{
		{"single sign-on, not set up", func() string { return render(t, SSOCard(SSOAppView{CanManage: true})) }, "setup=sso"},
		{"single sign-on, configured", func() string {
			return render(t, SSOCard(SSOAppView{CanManage: true, Configured: true, Enabled: true, Issuer: "https://id.example.test"}))
		}, "setup=sso"},
		{"unifi, not set up", func() string { return render(t, RouterCard(RouterAppView{Kind: UniFiRouter, Available: true})) }, "setup=unifi"},
		{"unifi, configured", func() string {
			return render(t, RouterCard(RouterAppView{Kind: UniFiRouter, Available: true, Configured: true, URL: "https://unifi.example.test"}))
		}, "setup=unifi"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			launchers := openingTags(test.render(), "<a ", test.target)
			if len(launchers) == 0 {
				t.Fatalf("no launcher for %s appeared on the card", test.target)
			}
			for _, launcher := range launchers {
				if !strings.Contains(launcher, "data-replica-primary-action") {
					t.Errorf("launcher is not marked primary-only: %s", launcher)
				}
			}
		})
	}
}

// A card that is set up also offers Remove, which is a write like any other.
func TestIntegrationRemoveButtonsAreMarkedPrimaryOnly(t *testing.T) {
	for name, html := range map[string]string{
		"single sign-on": render(t, SSOCard(SSOAppView{CanManage: true, Configured: true, Enabled: true})),
		"unifi":          render(t, RouterCard(RouterAppView{Kind: UniFiRouter, Available: true, Configured: true, URL: "https://unifi.example.test"})),
	} {
		buttons := openingTags(html, "<button ", "-dialog\"")
		if len(buttons) == 0 {
			t.Fatalf("%s: no remove button appeared on the card", name)
		}
		for _, button := range buttons {
			if strings.Contains(button, "remove-") && !strings.Contains(button, "data-replica-primary-action") {
				t.Errorf("%s: remove is not marked primary-only: %s", name, button)
			}
		}
	}
}

func TestSSOCardActionsMatchIntegrationOrderAndEmphasis(t *testing.T) {
	t.Parallel()
	enabled := render(t, SSOCard(SSOAppView{CanManage: true, Configured: true, Enabled: true}))
	previous := -1
	for _, label := range []string{"Edit Setup", "Pause", "Test Connection"} {
		position := strings.Index(enabled, ">"+label+"</span>")
		if position <= previous {
			t.Fatalf("enabled SSO action %q is missing or out of order", label)
		}
		previous = position
	}
	if strings.Contains(enabled, ">Disable</span>") {
		t.Error("enabled SSO card still labels its reversible toggle Disable")
	}
	check := enabled[strings.Index(enabled, `hx-post="/ui/integrations/sso/check"`):]
	button := openingTags(check, "<button ", "")[0]
	if !strings.Contains(button, `class="button"`) || strings.Contains(button, "outline") {
		t.Errorf("enabled SSO Test Connection is not the primary button: %s", button)
	}

	paused := render(t, SSOCard(SSOAppView{CanManage: true, Configured: true}))
	check = paused[strings.Index(paused, `hx-post="/ui/integrations/sso/check"`):]
	button = openingTags(check, "<button ", "")[0]
	if !strings.Contains(paused, ">Resume</span>") {
		t.Error("paused SSO card does not offer Resume")
	}
	if !strings.Contains(button, `class="button"`) || strings.Contains(button, "outline") {
		t.Errorf("paused SSO Test Connection is not the primary button: %s", button)
	}
}

func TestDynamicDNSCardUsesSharedStatusBadges(t *testing.T) {
	tests := []struct {
		name     string
		view     DynamicDNSAppView
		expected string
	}{
		{
			name:     "not configured",
			view:     DynamicDNSAppView{Available: true},
			expected: `class="status-badge" id="dynamic-dns-badge">Not set up</span>`,
		},
		{
			name:     "active",
			view:     DynamicDNSAppView{Available: true, Configured: true, Enabled: true, CredentialsConfigured: true},
			expected: `class="status-badge success" id="dynamic-dns-badge">Active</span>`,
		},
		{
			name: "failed publication",
			view: DynamicDNSAppView{
				Available: true, Configured: true, Enabled: true, CredentialsConfigured: true,
				Status: DynamicDNSStatusView{LastError: "provider rejected the request"},
			},
			expected: `class="status-badge danger" id="dynamic-dns-badge">Needs attention</span>`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if html := render(t, DynamicDNSCard(test.view)); !strings.Contains(html, test.expected) {
				t.Errorf("Dynamic DNS card does not use the shared status treatment %q", test.expected)
			}
		})
	}
}

func TestDynamicDNSCardShowsCopyableAddressesWithFullAddressTitles(t *testing.T) {
	t.Parallel()
	view := DynamicDNSAppView{
		Available: true, Configured: true, Enabled: true,
		Publishers: []DynamicDNSPublisherView{{
			Provider: "cloudflare",
			Zones: []DynamicDNSZoneView{{
				Zone: "example.com", Names: "home.example.com", PublishIPv4: true, PublishIPv6: true, TTL: 300,
			}},
		}},
		Status: DynamicDNSStatusView{
			LastPublished: "Sep 5, 2026 1:12 PM",
			IPv4:          "203.0.113.42",
			IPv6:          "2001:db8:1234:5678:90ab:cdef:1234:5678",
		},
	}
	html := render(t, DynamicDNSCard(view))
	for _, expected := range []string{
		`class="nav-icon icon-cloud-sync"`,
		`<path d="m17 18-1.535 1.605`,
		"Last published",
		"Sep 5, 2026 1:12 PM",
		`title="203.0.113.42"`,
		`title="2001:db8:1234:5678:90ab:cdef:1234:5678"`,
		`<dt>IPv6</dt>`,
		`id="dynamic-dns-ipv4"`,
		`data-copy-target="dynamic-dns-ipv4"`,
		`aria-label="Copy IPv4 address"`,
		`id="dynamic-dns-ipv6"`,
		`data-copy-target="dynamic-dns-ipv6"`,
		`aria-label="Copy IPv6 address"`,
	} {
		if !strings.Contains(html, expected) {
			t.Errorf("Dynamic DNS card does not contain %q", expected)
		}
	}
	if strings.Contains(html, `<dt>Interval</dt>`) {
		t.Error("Dynamic DNS card still presents the polling interval as a status fact")
	}
	if published, ipv6 := strings.Index(html, "Last published"), strings.Index(html, ">IPv6<"); published < ipv6 {
		t.Error("Last published is not the final Dynamic DNS status fact")
	}

	view.Status.LastPublished = ""
	if html := render(t, DynamicDNSCard(view)); !strings.Contains(html, `<dd>Never</dd>`) {
		t.Error("Dynamic DNS card does not use the Never fallback before its first publication")
	}

	view.Status.IPv4 = ""
	view.Status.IPv6 = ""
	if html := render(t, DynamicDNSCard(view)); strings.Contains(html, `data-copy-target="dynamic-dns-ip`) {
		t.Error("Dynamic DNS card offers to copy an address that has not been discovered")
	}
}

func TestDynamicDNSPublisherEditorUsesCollapsibleStatusSummary(t *testing.T) {
	t.Parallel()
	configured := DynamicDNSPublisherView{
		Provider: "cloudflare", CredentialsConfigured: true,
		Zones: []DynamicDNSZoneView{{Zone: "example.com", Names: "home.example.com\nvpn.example.com", PublishIPv4: true, TTL: 300}},
	}
	html := render(t, DynamicDNSPublisherEditor(configured, "0", false))
	details := openingTags(html, "<details ", "dynamic-dns-publisher")
	if len(details) != 1 || strings.Contains(details[0], " open") {
		t.Fatalf("configured publisher should render collapsed: %v", details)
	}
	for _, expected := range []string{"<summary>", `class="status-badge success">Configured</span>`, ">Cloudflare</strong>", "1 zone · 2 hosts"} {
		if !strings.Contains(html, expected) {
			t.Errorf("configured publisher summary does not contain %q", expected)
		}
	}
	zones := openingTags(html, "<details ", "dynamic-dns-zone")
	if len(zones) < 1 || strings.Contains(zones[0], " open") {
		t.Fatalf("configured zone should render collapsed: %v", zones)
	}
	if !strings.Contains(html, ">example.com</strong>") || !strings.Contains(html, "2 hosts · A") || strings.Contains(html, ">Zone 1</strong>") {
		t.Error("configured zone summary is missing its identifying details")
	}
	if !strings.Contains(html, `type="hidden" name="publisher_0_provider" value="cloudflare"`) || strings.Contains(html, `<span>Provider</span><select`) {
		t.Error("configured publisher should carry its fixed provider without rendering a provider picker")
	}

	unconfigured := DynamicDNSPublisherView{Provider: "route53", Zones: []DynamicDNSZoneView{{PublishIPv4: true}}}
	html = render(t, DynamicDNSPublisherEditor(unconfigured, "0", false))
	details = openingTags(html, "<details ", "dynamic-dns-publisher")
	if len(details) != 1 || !strings.Contains(details[0], " open") {
		t.Fatalf("unconfigured publisher should render expanded: %v", details)
	}
	if !strings.Contains(html, `class="status-badge">Needs credentials</span>`) {
		t.Error("unconfigured publisher summary is missing its credential badge")
	}
	if !strings.Contains(html, ">Amazon Route 53</strong>") {
		t.Error("unconfigured publisher summary does not retain the provider chosen before insertion")
	}
	zones = openingTags(html, "<details ", "dynamic-dns-zone")
	if len(zones) < 1 || !strings.Contains(zones[0], " open") {
		t.Fatalf("unconfigured zone should render expanded: %v", zones)
	}
	if !strings.Contains(html, ">New zone</strong>") {
		t.Error("empty zone summary is missing its descriptive fallback")
	}
}

func TestDynamicDNSSetupUsesProviderMenuAndGlobalPublishingSettings(t *testing.T) {
	t.Parallel()
	html := render(t, DynamicDNSSetupDialog(DynamicDNSAppView{Interval: "5m", TTL: 600}))
	for _, expected := range []string{
		`class="nav-icon icon-globe"`,
		`data-dynamic-dns-add-provider-menu`,
		`data-dynamic-dns-add-publisher data-provider="cloudflare"`,
		`data-dynamic-dns-add-publisher data-provider="route53"`,
		`name="interval" placeholder="5m" required value="5m"`,
		`name="ttl" required type="number" value="600"`,
		// The provider limits script rewrites the TTL help, which still
		// describes the field.
		`<small id="dynamic-dns-ttl-help" data-dynamic-dns-ttl-hint>`,
		`aria-describedby="dynamic-dns-ttl-help"`,
		// The add-zone template fills in both keys of the name list's ids.
		`aria-describedby="dynamic-dns-publisher-__PUBLISHER__-zone-__ZONE__-names-help"`,
		`data-dynamic-dns-publishers-empty`,
	} {
		if !strings.Contains(html, expected) {
			t.Errorf("dynamic DNS setup does not contain %q", expected)
		}
	}
	if strings.Contains(html, `<span>Provider</span><select`) || strings.Contains(html, `_zone___ZONE___ttl`) {
		t.Error("dynamic DNS setup still renders per-publisher provider or per-zone TTL controls")
	}
}

func TestDynamicDNSStatusPollingDoesNotReloadAfterEverySwap(t *testing.T) {
	t.Parallel()
	for _, running := range []bool{false, true} {
		trigger := dynamicDNSStatusPoll(running)
		if strings.Contains(trigger, "load") {
			t.Errorf("dynamic DNS status trigger %q reloads immediately after replacing itself", trigger)
		}
	}
}

func TestDynamicDNSStatusPanelDisclosesProviderDetails(t *testing.T) {
	t.Parallel()
	html := render(t, DynamicDNSStatusPanel(DynamicDNSAppView{Status: DynamicDNSStatusView{
		LastError:       "Cloudflare rejected the request: Invalid request headers (code 6003).",
		LastErrorDetail: "{\n  \"code\": 6003\n}",
	}}))
	for _, expected := range []string{
		"Last publish failed",
		"Cloudflare rejected the request",
		"View provider details",
		`<pre>{`,
		`&#34;code&#34;: 6003`,
	} {
		if !strings.Contains(html, expected) {
			t.Errorf("Dynamic DNS status panel does not contain %q", expected)
		}
	}
}

func TestDynamicDNSAddressPlaceholdersAreDashes(t *testing.T) {
	t.Parallel()
	view := DynamicDNSAppView{Publishers: []DynamicDNSPublisherView{{
		Zones: []DynamicDNSZoneView{{PublishIPv4: true, PublishIPv6: true}},
	}}}
	if got := dynamicDNSIPv4(view); got != "—" {
		t.Errorf("empty IPv4 label = %q, want em dash", got)
	}
	if got := dynamicDNSIPv6(view); got != "—" {
		t.Errorf("empty IPv6 label = %q, want em dash", got)
	}
}

func render(t *testing.T, component templ.Component) string {
	t.Helper()
	var out strings.Builder
	if err := component.Render(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// openingTags returns the opening tags of the given kind that mention needle.
func openingTags(html, kind, needle string) []string {
	var tags []string
	for _, fragment := range strings.Split(html, kind)[1:] {
		if tag, _, found := strings.Cut(fragment, ">"); found && strings.Contains(tag, needle) {
			tags = append(tags, tag)
		}
	}
	return tags
}

// The integration cards are in alphabetical order by title, so a new
// integration has an obvious place and operators can scan for one.
func TestIntegrationCardsAreAlphabetical(t *testing.T) {
	html := render(t, IntegrationsContent(IntegrationsPageView{
		SSO: SSOAppView{Available: true}, UniFi: RouterAppView{Kind: UniFiRouter}, OPNsense: RouterAppView{Kind: OPNsenseRouter},
	}))
	titles := []string{"Dynamic DNS", "MCP Server", "OPNsense Host Sync", "Single Sign-On", "UniFi Host Sync"}
	last := -1
	for _, title := range titles {
		position := strings.Index(html, ">"+title+"<")
		if position < 0 {
			t.Fatalf("integration card %q is missing", title)
		}
		if position < last {
			t.Errorf("integration card %q is out of alphabetical order", title)
		}
		last = position
	}
}
