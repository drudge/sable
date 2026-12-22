package opnsense

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// searchList is the envelope every OPNsense search endpoint answers with.
type searchList[T any] struct {
	Total int `json:"total"`
	Rows  []T `json:"rows"`
}

// complete reports whether the list holds every row the firewall counted.
func (list *searchList[T]) complete() bool { return list.Total <= len(list.Rows) }

// number reads a JSON number that some OPNsense releases send as a string,
// and treats null or an empty string as zero.
type number int64

func (value *number) UnmarshalJSON(data []byte) error {
	data = bytes.Trim(bytes.TrimSpace(data), `"`)
	if len(data) == 0 || string(data) == "null" {
		*value = 0
		return nil
	}
	// A value that is not a number reads as zero: one odd field must not
	// fail the whole read.
	parsed, _ := strconv.ParseInt(string(data), 10, 64)
	*value = number(parsed)
	return nil
}

// marks reads is_reserved, which is a list of the identifiers a reservation
// matched on, and counts it as set when the list holds anything. A firewall
// that sends something else is read as no reservation.
type marks bool

func (value *marks) UnmarshalJSON(data []byte) error {
	var list []string
	*value = marks(json.Unmarshal(data, &list) == nil && len(list) > 0)
	return nil
}

// interfaceRow is one row of interfaces/overview/interfaces_info. Only
// assigned interfaces carry an identifier, such as lan or opt1, which is
// stable across renames of the description.
type interfaceRow struct {
	Identifier  string        `json:"identifier"`
	Description string        `json:"description"`
	Device      string        `json:"device"`
	Enabled     bool          `json:"enabled"`
	MAC         string        `json:"macaddr"`
	IPv4        []interfaceIP `json:"ipv4"`
	IPv6        []interfaceIP `json:"ipv6"`
	Gateways    []string      `json:"gateways"`
}

type interfaceIP struct {
	Address string `json:"ipaddr"`
}

// leaseRow is one lease from Dnsmasq (dnsmasq/leases/search) or Kea
// (kea/leases4/search). Kea adds state; Dnsmasq leaves it out, which reads as
// zero, the state of a lease in use.
type leaseRow struct {
	Address    string `json:"address"`
	MAC        string `json:"hwaddr"`
	Hostname   string `json:"hostname"`
	Expire     number `json:"expire"`
	State      number `json:"state"`
	Interface  string `json:"if_name"`
	IsReserved marks  `json:"is_reserved"`
}

// dnsmasqHostRow is one Dnsmasq host entry (dnsmasq/settings/search_host). An
// entry with a hardware address is a DHCP reservation; one without is only a
// DNS override, which Sable leaves to the firewall.
type dnsmasqHostRow struct {
	Host   string `json:"host"`
	IP     string `json:"ip"`
	MAC    string `json:"hwaddr"`
	Ignore string `json:"ignore"`
}

// keaReservationRow is one Kea DHCPv4 reservation
// (kea/dhcpv4/search_reservation).
type keaReservationRow struct {
	Address  string `json:"ip_address"`
	MAC      string `json:"hw_address"`
	Hostname string `json:"hostname"`
}

// discoveryRow is one host Hostwatch has seen
// (hostdiscovery/service/search). interface_name is the interface's
// description, not its identifier.
type discoveryRow struct {
	Interface string `json:"interface_name"`
	MAC       string `json:"ether_address"`
	Address   string `json:"ip_address"`
	LastSeen  string `json:"last_seen"`
}

// neighborRow is one ARP (diagnostics/interface/search_arp) or NDP
// (diagnostics/interface/search_ndp) entry. intf is the interface's device,
// such as vtnet0. NDP leaves out expired and permanent.
type neighborRow struct {
	MAC       string `json:"mac"`
	Address   string `json:"ip"`
	Device    string `json:"intf"`
	Expired   bool   `json:"expired"`
	Permanent bool   `json:"permanent"`
}

// hostLabel turns a lease's host name into the label Sable names it by. Kea
// sends a fully qualified name with a trailing dot, and both servers write
// "*" for a client that sent no name; the domain is the firewall's to choose,
// so only the first label is kept.
func hostLabel(name string) string {
	name = strings.TrimSpace(name)
	if name == "*" {
		return ""
	}
	label, _, _ := strings.Cut(strings.TrimSuffix(name, "."), ".")
	return label
}

// normalizeMAC lowercases a hardware address so the same device matches
// across endpoints.
func normalizeMAC(mac string) string {
	return strings.ToLower(strings.TrimSpace(mac))
}
