package opnsense

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drudge/sable/internal/routers"
)

// captured is when the fixtures in testdata were read from the firewall.
var captured = time.Date(2026, 12, 22, 3, 35, 0, 0, time.UTC)

// firewall serves fixture files by API path, or a body given inline as bytes.
// A path mapped to a number
// answers with that status instead; a path left out answers 404, as an
// endpoint this OPNsense version does not have would.
type firewall map[string]any

func (routes firewall) serve(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			t.Errorf("%s %s: the reader must only send GET", request.Method, request.URL.Path)
		}
		key, secret, ok := request.BasicAuth()
		if !ok || key != "key" || secret != "secret" {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.Contains(request.URL.Path, "search") && request.URL.Query().Get("rowCount") != "-1" {
			t.Errorf("%s did not ask for every row", request.URL.Path)
		}
		switch route := routes[strings.TrimPrefix(request.URL.Path, "/api/")].(type) {
		case string:
			body, err := os.ReadFile(filepath.Join("testdata", route))
			if err != nil {
				t.Errorf("fixture %s: %v", route, err)
			}
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write(body)
		case []byte:
			_, _ = writer.Write(route)
		case int:
			writer.WriteHeader(route)
		default:
			http.NotFound(writer, request)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func (routes firewall) client(t *testing.T, credentials Credentials) *Client {
	t.Helper()
	server := routes.serve(t)
	client, err := New(Options{URL: server.URL, Credentials: credentials, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	client.now = func() time.Time { return captured }
	t.Cleanup(client.Close)
	return client
}

var key = Credentials{Key: "key", Secret: "secret"}

// dnsmasqFirewall is the firewall as captured with Dnsmasq serving OPT1 and
// Kea off.
func dnsmasqFirewall() firewall {
	return firewall{
		"interfaces/overview/interfaces_info": "interfaces-info.json",
		"kea/leases4/search":                  "kea-leases4-when-disabled.json",
		"dnsmasq/leases/search":               "dnsmasq-leases.json",
		"dnsmasq/settings/search_host":        "dnsmasq-hosts.json",
		"hostdiscovery/service/search":        "hostdiscovery.json",
		"diagnostics/interface/search_arp":    "arp.json",
		"diagnostics/interface/search_ndp":    "ndp.json",
	}
}

func hostList(hosts []routers.Host) string {
	parts := make([]string, 0, len(hosts))
	for _, host := range hosts {
		part := host.Hostname + "@" + host.Address.String() + " on " + host.NetworkID
		if host.Reserved {
			part += " reserved"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ", ")
}

func TestInventoryFromDnsmasq(t *testing.T) {
	t.Parallel()
	inventory, err := dnsmasqFirewall().client(t, key).Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(inventory.Networks) != 2 {
		t.Fatalf("networks = %+v, want LAN and OPT1 without the WAN uplink or loopback", inventory.Networks)
	}
	lan, opt1 := inventory.Networks[0], inventory.Networks[1]
	if lan.ID != "lan" || lan.Name != "LAN" || lan.Subnets[0] != netip.MustParsePrefix("192.168.1.0/24") || lan.Gateway != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("lan = %+v", lan)
	}
	if opt1.ID != "opt1" || opt1.Slug != "opt1" || len(opt1.Subnets) != 1 || opt1.Subnets[0] != netip.MustParsePrefix("10.99.0.0/24") {
		t.Fatalf("opt1 = %+v", opt1)
	}
	if got, want := hostList(inventory.Hosts), "reserved-client@10.99.0.50 on opt1 reserved, test-client@10.99.0.119 on opt1"; got != want {
		t.Fatalf("hosts = %s, want %s", got, want)
	}
	if len(inventory.Gear) != 0 {
		t.Fatalf("gear = %+v, OPNsense has none", inventory.Gear)
	}
	var stations []string
	for _, station := range inventory.Stations {
		stations = append(stations, station.Name+"@"+station.Address.String()+" on "+station.NetworkID)
	}
	if got, want := strings.Join(stations, ", "), "test-client@10.99.0.119 on opt1, reserved-client@10.99.0.50 on opt1, @192.168.1.2 on lan"; got != want {
		t.Fatalf("stations = %s, want %s (the firewall's own interfaces left out)", got, want)
	}
	// Hostwatch saw test-client at 03:31:55, and the ARP table holds it now.
	if seen := inventory.Stations[0].LastSeen; !seen.Equal(captured) {
		t.Fatalf("test-client last seen %s, want the ARP reading at %s", seen, captured)
	}
}

func TestInventoryFromKeaIgnoresStaleDnsmasqLeases(t *testing.T) {
	t.Parallel()
	// After OPT1 moved to Kea, Dnsmasq still lists test-client at its old
	// address. Kea's lease is the current one. Without Hostwatch or the
	// neighbor tables, every live lease counts.
	inventory, err := firewall{
		"interfaces/overview/interfaces_info": "interfaces-info.json",
		"kea/leases4/search":                  "kea-leases4.json",
		"kea/dhcpv4/search_reservation":       "kea-reservations.json",
		"dnsmasq/leases/search":               "dnsmasq-leases-after-kea.json",
		"hostdiscovery/service/search":        http.StatusForbidden,
	}.client(t, key).Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hostList(inventory.Hosts), "reserved-client@10.99.0.50 on opt1 reserved, test-client@10.99.0.100 on opt1"; got != want {
		t.Fatalf("hosts = %s, want %s", got, want)
	}
	if len(inventory.Stations) != 0 {
		t.Fatalf("stations = %+v, want none when nothing reports presence", inventory.Stations)
	}
}

func TestActiveHostsNeedALiveLeaseAndAPresentDevice(t *testing.T) {
	t.Parallel()
	leases := []leaseRow{
		{Address: "10.0.0.2", MAC: "AA:00:00:00:00:02", Hostname: "here", Expire: number(captured.Add(time.Hour).Unix())},
		{Address: "10.0.0.3", MAC: "aa:00:00:00:00:03", Hostname: "gone", Expire: number(captured.Add(time.Hour).Unix())},
		{Address: "10.0.0.4", MAC: "aa:00:00:00:00:04", Hostname: "expired", Expire: number(captured.Add(-time.Minute).Unix())},
		{Address: "10.0.0.5", MAC: "aa:00:00:00:00:05", Hostname: "released", State: 3},
		{Address: "10.0.0.6", MAC: "aa:00:00:00:00:06", Hostname: "*"},
		{Address: "10.0.0.7", MAC: "aa:00:00:00:00:07", Hostname: "laptop.home.arpa."},
	}
	present := map[string]bool{}
	for _, lease := range leases {
		present[normalizeMAC(lease.MAC)] = lease.Hostname != "gone"
	}
	hosts := activeHosts(leases, neighborhood{known: true, present: present}, captured)
	if got, want := hostList(hosts), "here@10.0.0.2 on , laptop@10.0.0.7 on "; got != want {
		t.Fatalf("hosts = %s, want %s", got, want)
	}
	if hosts[0].MAC != "aa:00:00:00:00:02" {
		t.Fatalf("MAC %q was not lowercased", hosts[0].MAC)
	}
}

func TestInventoryNeedsALeaseSource(t *testing.T) {
	t.Parallel()
	_, err := firewall{
		"interfaces/overview/interfaces_info": "interfaces-info.json",
		"kea/leases4/search":                  http.StatusForbidden,
		"dnsmasq/leases/search":               http.StatusForbidden,
	}.client(t, key).Inventory(context.Background())
	if !errors.Is(err, ErrNoLeaseSource) {
		t.Fatalf("err = %v, want ErrNoLeaseSource", err)
	}
}

func TestInventoryReportsRejectedKey(t *testing.T) {
	t.Parallel()
	_, err := dnsmasqFirewall().client(t, Credentials{Key: "key", Secret: "wrong"}).Inventory(context.Background())
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v, want ErrUnauthorized", err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Fatalf("error %q carries the secret", err)
	}
}

func TestInventoryRefusesAPartialList(t *testing.T) {
	t.Parallel()
	// A short list would remove the missing hosts' records, so the read
	// fails instead and the last records stay.
	routes := dnsmasqFirewall()
	routes["dnsmasq/leases/search"] = []byte(`{"total":3,"rowCount":1,"current":1,"rows":[{"address":"10.99.0.9","hwaddr":"aa:bb:cc:dd:ee:ff","hostname":"one"}]}`)
	if _, err := routes.client(t, key).Inventory(context.Background()); err == nil || !strings.Contains(err.Error(), "only part") {
		t.Fatalf("err = %v, want a refusal of the partial lease list", err)
	}
}

func TestVersionComesFromSystemInformation(t *testing.T) {
	t.Parallel()
	version, err := firewall{"diagnostics/system/system_information": "system-information.json"}.client(t, key).Version(context.Background())
	if err != nil || version != "OPNsense 26.7-amd64" {
		t.Fatalf("version = %q, %v", version, err)
	}
}

func TestNewRejectsUnusableOptions(t *testing.T) {
	t.Parallel()
	for name, options := range map[string]Options{
		"no URL":       {Credentials: key},
		"bad scheme":   {URL: "ftp://firewall", Credentials: key},
		"no secret":    {URL: "https://firewall", Credentials: Credentials{Key: "key"}},
		"missing CA":   {URL: "https://firewall", Credentials: key, CAFile: "/nonexistent/ca.pem"},
		"no host part": {URL: "https://", Credentials: key},
	} {
		if _, err := New(options); err == nil {
			t.Errorf("%s: New accepted %+v", name, options)
		}
	}
	client, err := New(Options{URL: "firewall.home.arpa:8443/ui/", Credentials: key})
	if err != nil || client.baseURL.String() != "https://firewall.home.arpa:8443" {
		t.Fatalf("New = %v, %v; want https and the path dropped", client, err)
	}
}

func TestHostLabel(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]string{
		"test-client.":      "test-client",
		" nas ":             "nas",
		"*":                 "",
		"laptop.home.arpa.": "laptop",
		"":                  "",
		"Living-Room-TV":    "Living-Room-TV",
	} {
		if got := hostLabel(input); got != want {
			t.Errorf("hostLabel(%q) = %q, want %q", input, got, want)
		}
	}
}
