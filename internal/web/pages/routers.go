package pages

import "github.com/a-h/templ"

// RouterKind is what sets one router integration's card and wizard apart from
// another's. Everything else about them is shared.
type RouterKind struct {
	// Key names the integration in element IDs, routes, and ?setup=.
	Key string
	// Name is the router's product name, such as "UniFi".
	Name        string
	Title       string
	Glyph       string
	Description string
	// Intro is the empty card's pitch.
	Intro string
	// Device is what Sable connects to, such as "controller" or "firewall".
	Device string
	// URLPlaceholder and CAPlaceholder seed the connection fields.
	URLPlaceholder string
	CAPlaceholder  string
	// Reads says what Sable reads, on the connection step.
	Reads string
	// DefaultTimeout is the request timeout used when the field is blank.
	DefaultTimeout string
	// Network names one of the router's networks, such as "network" or
	// "interface".
	Network string
	// FindsDevices offers the Insights option to read the router without
	// publishing anything.
	FindsDevices bool
}

// UniFiRouter describes the UniFi integration.
var UniFiRouter = RouterKind{
	Key: "unifi", Name: "UniFi", Title: "UniFi Host Sync", Glyph: "wifi-sync",
	Description:    "Publishes UniFi reservations and connected clients as A, AAAA, and PTR records.",
	Intro:          "Point Sable at your UniFi controller, choose which networks to publish, and map each one to a zone. Sable creates the forward and reverse zones it needs and keeps them current.",
	Device:         "controller",
	URLPlaceholder: "https://192.168.1.1", CAPlaceholder: "/etc/sable/unifi-ca.pem",
	Reads:          "Sable reads networks, reservations, and connected clients. It never writes to UniFi.",
	DefaultTimeout: "90s", Network: "network", FindsDevices: true,
}

// OPNsenseRouter describes the OPNsense integration.
var OPNsenseRouter = RouterKind{
	Key: "opnsense", Name: "OPNsense", Title: "OPNsense Host Sync", Glyph: "router",
	Description:    "Publishes OPNsense DHCP reservations and leases as A, AAAA, and PTR records.",
	Intro:          "Point Sable at your OPNsense firewall, choose which interfaces to publish, and map each one to a zone. Sable creates the forward and reverse zones it needs and keeps them current.",
	Device:         "firewall",
	URLPlaceholder: "https://192.168.1.1", CAPlaceholder: "/etc/sable/opnsense-ca.pem",
	Reads:          "Sable reads interfaces, DHCP leases and static mappings, and the ARP and NDP tables. It only ever reads.",
	DefaultTimeout: "30s", Network: "interface", FindsDevices: true,
}

// IDFor names an element of this integration, such as "unifi-card".
func (kind RouterKind) IDFor(part string) string { return kind.Key + "-" + part }

// Route is the path of one of this integration's console actions.
func (kind RouterKind) Route(action string) string {
	return "/ui/integrations/" + kind.Key + "/" + action
}

// SetupHref opens this integration's setup wizard.
func (kind RouterKind) SetupHref() templ.SafeURL {
	return templ.SafeURL("/integrations?setup=" + kind.Key)
}
