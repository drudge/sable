package opnsense

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/drudge/sable/internal/routers"
)

// Inventory reads the firewall's networks, DHCP reservations and leases, and
// the devices on the network in one pass.
//
// Leases come from Kea and Dnsmasq both, since OPNsense can run each on
// different interfaces. Dnsmasq keeps listing the leases it gave out after an
// interface moves to Kea, so where Kea serves an interface or knows a device,
// Kea's lease wins. A lease counts as active only while Hostwatch or the
// neighbor tables see its device, when either can be read, because a lease
// outlives a device that has left by hours.
func (client *Client) Inventory(ctx context.Context) (routers.Inventory, error) {
	layout, err := client.interfaces(ctx)
	if err != nil {
		return routers.Inventory{}, err
	}
	leases, reserved, err := client.dhcp(ctx)
	if err != nil {
		return routers.Inventory{}, err
	}
	neighbors, err := client.neighbors(ctx, layout)
	if err != nil {
		return routers.Inventory{}, err
	}
	now := client.now()
	stations := neighbors.stations(leases)
	active := activeHosts(leases, neighbors, now)
	for index := range reserved {
		reserved[index].IPv6 = neighbors.ipv6[reserved[index].MAC]
	}
	hosts := routers.WithoutDisplacedReservations(routers.MergeHosts(reserved, active), stations)
	return routers.Inventory{
		Networks: layout.networks,
		Hosts:    routers.PlaceHosts(layout.networks, hosts),
		Stations: routers.PlaceStations(layout.networks, stations),
	}, nil
}

// layout is what the interface list says: the networks Sable can map, and how
// other endpoints name the same interface.
type layout struct {
	networks []routers.Network
	// byDevice and byDescription find an interface's identifier from the
	// device the neighbor tables name and the description Hostwatch names.
	byDevice      map[string]string
	byDescription map[string]string
	// own holds the firewall's own hardware addresses, which are not devices
	// on the network.
	own map[string]bool
}

// interfaces reads the assigned interfaces. An interface with a gateway is an
// uplink, not a network devices live on, and loopback has nothing to name.
func (client *Client) interfaces(ctx context.Context) (layout, error) {
	var list searchList[interfaceRow]
	if err := client.get(ctx, "interfaces/overview/interfaces_info", &list); err != nil {
		return layout{}, err
	}
	result := layout{byDevice: map[string]string{}, byDescription: map[string]string{}, own: map[string]bool{}}
	for _, row := range list.Rows {
		if mac := normalizeMAC(row.MAC); mac != "" && mac != "00:00:00:00:00:00" {
			result.own[mac] = true
		}
		if row.Identifier == "" || !row.Enabled || strings.HasPrefix(row.Identifier, "lo") {
			continue
		}
		result.byDevice[row.Device] = row.Identifier
		result.byDescription[row.Description] = row.Identifier
		if len(row.Gateways) > 0 {
			continue
		}
		if network, ok := row.network(); ok {
			result.networks = append(result.networks, network)
		}
	}
	return result, nil
}

// network turns an interface into a network, keyed by its identifier. The
// interface's own IPv4 address is the gateway its DHCP hands out.
func (row interfaceRow) network() (routers.Network, bool) {
	network := routers.Network{ID: row.Identifier, Name: row.Description, Slug: routers.SanitizeLabel(row.Description)}
	for _, entry := range slices.Concat(row.IPv4, row.IPv6) {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(entry.Address))
		if err != nil || prefix.Addr().IsLinkLocalUnicast() || prefix.Addr().IsLoopback() {
			continue
		}
		if prefix.Addr().Is4() && !network.Gateway.IsValid() {
			network.Gateway = prefix.Addr()
		}
		network.Subnets = append(network.Subnets, prefix.Masked())
	}
	return network, network.Addressable()
}

// dhcp reads the leases and reservations of both DHCP servers. Each endpoint
// is optional, since a key may only hold the privilege for the server in use,
// but at least one has to answer.
func (client *Client) dhcp(ctx context.Context) (leases []leaseRow, reserved []routers.Host, err error) {
	answered := false
	read := func(endpoint string, target any) error {
		err := client.get(ctx, endpoint, target)
		if err == nil {
			answered = true
		}
		if optional(err) {
			return nil
		}
		return err
	}
	var kea, dnsmasq searchList[leaseRow]
	var dnsmasqHosts searchList[dnsmasqHostRow]
	var keaReservations searchList[keaReservationRow]
	for _, step := range []struct {
		endpoint string
		target   any
	}{
		{"kea/leases4/search", &kea},
		{"dnsmasq/leases/search", &dnsmasq},
		{"dnsmasq/settings/search_host", &dnsmasqHosts},
		{"kea/dhcpv4/search_reservation", &keaReservations},
	} {
		if err := read(step.endpoint, step.target); err != nil {
			return nil, nil, err
		}
	}
	if !answered {
		return nil, nil, ErrNoLeaseSource
	}
	return preferKea(kea.Rows, dnsmasq.Rows), reservations(dnsmasqHosts.Rows, keaReservations.Rows), nil
}

// preferKea keeps every Kea lease and the Dnsmasq leases for devices and
// interfaces Kea does not serve.
func preferKea(kea, dnsmasq []leaseRow) []leaseRow {
	keaMACs := make(map[string]bool, len(kea))
	keaInterfaces := make(map[string]bool)
	for _, lease := range kea {
		keaMACs[normalizeMAC(lease.MAC)] = true
		keaInterfaces[lease.Interface] = true
	}
	leases := slices.Clone(kea)
	for _, lease := range dnsmasq {
		if !keaMACs[normalizeMAC(lease.MAC)] && (lease.Interface == "" || !keaInterfaces[lease.Interface]) {
			leases = append(leases, lease)
		}
	}
	return leases
}

// reservations turns both servers' reservations into reserved hosts. One
// without a hardware address, a name, or an IPv4 address can't be published
// or tied to a device.
func reservations(dnsmasq []dnsmasqHostRow, kea []keaReservationRow) []routers.Host {
	var hosts []routers.Host
	add := func(mac, name, address string) {
		parsed, err := netip.ParseAddr(strings.TrimSpace(address))
		mac, name = normalizeMAC(mac), hostLabel(name)
		if err != nil || !parsed.Is4() || mac == "" || name == "" {
			return
		}
		hosts = append(hosts, routers.Host{MAC: mac, Hostname: name, Address: parsed, Reserved: true})
	}
	for _, row := range dnsmasq {
		if row.Ignore != "1" {
			add(row.MAC, row.Host, row.IP)
		}
	}
	for _, row := range kea {
		add(row.MAC, row.Hostname, row.Address)
	}
	return hosts
}

// activeHosts turns live leases into hosts. A lease Kea marks declined,
// expired, or released, or whose time has run out, is not live.
func activeHosts(leases []leaseRow, neighbors neighborhood, now time.Time) []routers.Host {
	hosts := make([]routers.Host, 0, len(leases))
	for _, lease := range leases {
		mac, name := normalizeMAC(lease.MAC), hostLabel(lease.Hostname)
		address, err := netip.ParseAddr(strings.TrimSpace(lease.Address))
		if err != nil || !address.Is4() || mac == "" || name == "" || lease.State != 0 {
			continue
		}
		if lease.Expire > 0 && time.Unix(int64(lease.Expire), 0).Before(now) {
			continue
		}
		if neighbors.known && !neighbors.present[mac] {
			continue
		}
		hosts = append(hosts, routers.Host{MAC: mac, Hostname: name, Address: address, IPv6: neighbors.ipv6[mac], NetworkID: lease.Interface})
	}
	return hosts
}
