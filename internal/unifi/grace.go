package unifi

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
// from what the controller lists. The zero value is ready to use.
type RecentHosts struct {
	mu   sync.Mutex
	seen map[string]recentHost
}

type recentHost struct {
	host Host
	at   time.Time
}

// Hold records the hosts the controller lists now and returns them with
// every host seen within grace that is missing from them. A missing host is
// dropped at once when another host or a connected client now holds its
// address, since its name would otherwise point at someone else.
func (recent *RecentHosts) Hold(hosts []Host, stations []Station, now time.Time, grace time.Duration) []Host {
	recent.mu.Lock()
	defer recent.mu.Unlock()
	if recent.seen == nil {
		recent.seen = make(map[string]recentHost)
	}
	listed := make(map[string]bool, len(hosts))
	taken := make(map[netip.Addr]bool, len(hosts)+len(stations))
	for _, host := range hosts {
		key := strings.ToLower(host.MAC)
		listed[key] = true
		taken[host.Address] = true
		recent.seen[key] = recentHost{host: host, at: now}
	}
	for _, station := range stations {
		taken[station.Address] = true
	}
	held := slices.Clone(hosts)
	for key, entry := range recent.seen {
		if listed[key] {
			continue
		}
		if now.Sub(entry.at) >= grace || taken[entry.host.Address] {
			delete(recent.seen, key)
			continue
		}
		held = append(held, entry.host)
	}
	slices.SortFunc(held, func(left, right Host) int {
		if compared := strings.Compare(left.Hostname, right.Hostname); compared != 0 {
			return compared
		}
		return left.Address.Compare(right.Address)
	})
	return held
}
