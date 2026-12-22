package opnsense

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/drudge/sable/internal/routers"
)

// neighborhood is who is on the network now, read from Hostwatch and the ARP
// and NDP tables. The firewall's own interfaces are left out.
type neighborhood struct {
	// known is false when none of the three could be read, so presence is
	// unknown rather than empty.
	known   bool
	present map[string]bool
	// ipv6 holds each device's global and unique-local addresses.
	ipv6 map[string][]netip.Addr
	// seen is each device's IPv4 address, network, and when it was last
	// seen.
	seen map[string]sighting
}

type sighting struct {
	address   netip.Addr
	networkID string
	lastSeen  time.Time
}

// neighbors reads Hostwatch, then the ARP and NDP tables. Hostwatch keeps
// hosts it saw an hour or more ago; the tables only hold current ones. Each is
// optional.
func (client *Client) neighbors(ctx context.Context, layout layout) (neighborhood, error) {
	result := neighborhood{present: map[string]bool{}, ipv6: map[string][]netip.Addr{}, seen: map[string]sighting{}}
	now := client.now()
	var discovered searchList[discoveryRow]
	var arp, ndp searchList[neighborRow]
	for _, step := range []struct {
		endpoint string
		target   any
	}{
		{"hostdiscovery/service/search", &discovered},
		{"diagnostics/interface/search_arp", &arp},
		{"diagnostics/interface/search_ndp", &ndp},
	} {
		err := client.get(ctx, step.endpoint, step.target)
		if err == nil {
			result.known = true
		} else if !optional(err) {
			return neighborhood{}, err
		}
	}
	for _, row := range discovered.Rows {
		// Hostwatch writes no time while its service is stopped; such a
		// row only repeats the tables.
		lastSeen, err := time.Parse(time.RFC3339, strings.TrimSpace(row.LastSeen))
		if err != nil {
			continue
		}
		result.add(layout, row.MAC, row.Address, layout.byDescription[row.Interface], lastSeen)
	}
	for _, row := range arp.Rows {
		if !row.Expired && !row.Permanent {
			result.add(layout, row.MAC, row.Address, layout.byDevice[row.Device], now)
		}
	}
	for _, row := range ndp.Rows {
		result.add(layout, row.MAC, row.Address, layout.byDevice[row.Device], now)
	}
	for mac, addresses := range result.ipv6 {
		slices.SortFunc(addresses, netip.Addr.Compare)
		result.ipv6[mac] = slices.Compact(addresses)
	}
	return result, nil
}

// add records one sighting of a device. NDP writes link-local addresses with
// their zone, which is dropped before parsing.
func (result *neighborhood) add(layout layout, mac, raw, networkID string, at time.Time) {
	mac = normalizeMAC(mac)
	raw, _, _ = strings.Cut(strings.TrimSpace(raw), "%")
	address, err := netip.ParseAddr(raw)
	if mac == "" || layout.own[mac] || err != nil {
		return
	}
	address = address.Unmap()
	result.present[mac] = true
	if address.Is6() {
		if address.IsGlobalUnicast() {
			result.ipv6[mac] = append(result.ipv6[mac], address)
		}
		return
	}
	current, found := result.seen[mac]
	if !found || at.After(current.lastSeen) {
		result.seen[mac] = sighting{address: address, networkID: networkID, lastSeen: at}
	}
}

// stations lists every device seen on the network, named by its lease when it
// has one. A device seen only by IPv6 has no station: Insights tells devices
// apart by their IPv4 address.
func (result neighborhood) stations(leases []leaseRow) []routers.Station {
	names := make(map[string]string, len(leases))
	for _, lease := range leases {
		if name := hostLabel(lease.Hostname); name != "" {
			names[normalizeMAC(lease.MAC)] = name
		}
	}
	stations := make([]routers.Station, 0, len(result.seen))
	for mac, seen := range result.seen {
		stations = append(stations, routers.Station{
			MAC: mac, Name: names[mac], Address: seen.address, IPv6: result.ipv6[mac],
			NetworkID: seen.networkID, LastSeen: seen.lastSeen,
		})
	}
	slices.SortFunc(stations, func(left, right routers.Station) int { return strings.Compare(left.MAC, right.MAC) })
	return stations
}
