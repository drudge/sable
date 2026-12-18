package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A range end outside the subnet is refused once, in the form's words, on a
// cluster too: the bound is checked before the range is split across the
// nodes, not once for each node's share (issue #741).
func TestDHCPConsoleRefusesARangeOutsideTheSubnetOnceOnCluster(t *testing.T) {
	t.Parallel()
	server, configuration, _ := newDHCPClusterConsoleServer(t, "node-a", "")
	before := configuration.snapshot.Config.DHCP.Scopes[0].Ranges

	edit := url.Values{"id": {"lan"}, "name": {"Home"}, "subnet": {"192.0.2.0/24"}, "range_start": {"192.0.2.100"}, "range_end": {"203.0.113.5"}}
	response := dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes", edit)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("save a range outside the subnet = %d; want %d", response.Code, http.StatusUnprocessableEntity)
	}
	body := response.Body.String()
	if got := strings.Count(body, "must be inside"); got != 1 {
		t.Errorf("refusal names %d problems; want 1:\n%s", got, body)
	}
	expectContains(t, "refusal", body, "The range&#39;s end must be inside 192.0.2.0/24")
	if strings.Contains(body, "range&#39;s start") {
		t.Errorf("refusal names the range's start, which was not changed:\n%s", body)
	}
	if got := configuration.snapshot.Config.DHCP.Scopes[0].Ranges; len(got) != len(before) || got[0] != before[0] || got[1] != before[1] {
		t.Errorf("a refused save changed the ranges: %v; want %v", got, before)
	}
}

// The range pre-check reads the subnet and addresses as the save's own
// validation does (host bits masked, IPv4-mapped addresses unmapped), so a
// range it lets through is split across the nodes and one it would refuse is
// never stored whole: a cluster range with no node is leased by nobody.
func TestDHCPConsoleClusterSaveKeepsEveryRangeOnANode(t *testing.T) {
	t.Parallel()
	cases := map[string]url.Values{
		"subnet typed with a host address, range starts on it": {"subnet": {"192.0.2.5/24"}, "range_start": {"192.0.2.5"}, "range_end": {"192.0.2.199"}},
		"subnet typed with a host address, range ends on it":   {"subnet": {"192.0.2.150/24"}, "range_start": {"192.0.2.100"}, "range_end": {"192.0.2.150"}},
		"range start typed as an IPv4-mapped address":          {"subnet": {"192.0.2.0/24"}, "range_start": {"::ffff:192.0.2.100"}, "range_end": {"192.0.2.219"}},
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server, configuration, _ := newDHCPClusterConsoleServer(t, "node-a", "")
			form := url.Values{"id": {"lan"}, "name": {"Home"}}
			for key, value := range input {
				form[key] = value
			}
			response := dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes", form)
			for _, pool := range configuration.snapshot.Config.DHCP.Scopes[0].Ranges {
				if pool.Node == "" {
					t.Errorf("save answered %d and stored a range with no node: %v", response.Code, configuration.snapshot.Config.DHCP.Scopes[0].Ranges)
				}
			}
		})
	}
}
