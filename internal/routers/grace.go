package routers

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// HostGrace is how long a host keeps its records after it drops out of the
// controller's client list. A phone whose Wi-Fi naps leaves the list for a
// few minutes and comes back; without a grace period every nap removed its
// name and the next sync put it back, and each round trip was a zone change
// replicated to every node.
const HostGrace = 30 * time.Minute

// RecentHosts remembers the hosts of earlier syncs so a host that drops out
// briefly keeps its records. It lives in memory, so a restart starts over
// from what the router lists. The zero value is ready to use.
type RecentHosts struct {
	mu   sync.Mutex
	seen map[string]recentHost
}

// recentHost is a host as it was last listed. Its IPv6 addresses have a clock
// of their own, because the router can list a host without them: a reservation
// stays listed while its device is away, and a poll can leave them out for a
// connected device.
type recentHost struct {
	host   Host
	at     time.Time
	ipv6At time.Time
}

// Hold records the hosts the router lists now and returns them with
// every host seen within grace that is missing from them. A missing host is
// dropped at once when another host or a connected client now holds its
// address, since its name would otherwise point at someone else. A host listed
// without IPv6 addresses keeps the ones seen within grace on the same terms,
// unless its IPv4 address changed.
func (recent *RecentHosts) Hold(hosts []Host, stations []Station, now time.Time, grace time.Duration) []Host {
	recent.mu.Lock()
	defer recent.mu.Unlock()
	if recent.seen == nil {
		recent.seen = make(map[string]recentHost)
	}
	listed := make(map[string]bool, len(hosts))
	taken := make(map[netip.Addr]bool, len(hosts)+len(stations))
	owners := ipv6Owners(hosts, stations)
	held := slices.Clone(hosts)
	for index, host := range held {
		key := strings.ToLower(host.MAC)
		listed[key] = true
		taken[host.Address] = true
		entry := recentHost{host: host, at: now, ipv6At: now}
		previous, found := recent.seen[key]
		if found && len(host.IPv6) == 0 && previous.host.Address == host.Address {
			entry.host.IPv6, entry.ipv6At = previous.heldIPv6(key, owners, now, grace), previous.ipv6At
			held[index].IPv6 = entry.host.IPv6
		}
		entry.host.IPv6 = slices.Clone(entry.host.IPv6)
		recent.seen[key] = entry
	}
	for _, station := range stations {
		taken[station.Address] = true
	}
	for key, entry := range recent.seen {
		if listed[key] {
			continue
		}
		if now.Sub(entry.at) >= grace || taken[entry.host.Address] {
			delete(recent.seen, key)
			continue
		}
		entry.host.IPv6 = entry.heldIPv6(key, owners, now, grace)
		held = append(held, entry.host)
		entry.host.IPv6 = slices.Clone(entry.host.IPv6)
		recent.seen[key] = entry
	}
	slices.SortFunc(held, func(left, right Host) int {
		if compared := strings.Compare(left.Hostname, right.Hostname); compared != 0 {
			return compared
		}
		return left.Address.Compare(right.Address)
	})
	return held
}

// heldIPv6 returns a copy of the entry's IPv6 addresses that are still worth
// publishing: none once grace has passed since the router reported them, and
// never one that another device now holds.
func (entry recentHost) heldIPv6(key string, owners map[netip.Addr]string, now time.Time, grace time.Duration) []netip.Addr {
	if now.Sub(entry.ipv6At) >= grace {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(entry.host.IPv6), func(address netip.Addr) bool {
		owner, owned := owners[address]
		return owned && owner != key
	})
}

// ipv6Owners maps each IPv6 address the router reports now to the hardware
// address of the device holding it.
func ipv6Owners(hosts []Host, stations []Station) map[netip.Addr]string {
	owners := make(map[netip.Addr]string)
	add := func(mac string, addresses []netip.Addr) {
		for _, address := range addresses {
			if address.Is6() {
				owners[address] = strings.ToLower(mac)
			}
		}
	}
	for _, host := range hosts {
		add(host.MAC, append([]netip.Addr{host.Address}, host.IPv6...))
	}
	for _, station := range stations {
		add(station.MAC, station.Addresses())
	}
	return owners
}
