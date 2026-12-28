package routers

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestRecentHostsHoldsAHostThroughAShortAbsence(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, time.December, 21, 18, 0, 0, 0, time.UTC)
	phone := Host{MAC: "AA:BB:CC:00:00:01", Hostname: "phone", Address: netip.MustParseAddr("10.0.7.50")}
	laptop := Host{MAC: "aa:bb:cc:00:00:02", Hostname: "laptop", Address: netip.MustParseAddr("10.0.7.51")}
	var recent RecentHosts

	if held := recent.Hold([]Host{phone, laptop}, nil, start, HostGrace); len(held) != 2 {
		t.Fatalf("first sync held %d hosts, want 2", len(held))
	}
	// The phone naps: it is still published a few minutes later.
	held := recent.Hold([]Host{laptop}, nil, start.Add(5*time.Minute), HostGrace)
	if len(held) != 2 || held[1].Hostname != "phone" {
		t.Fatalf("held during the nap = %+v, want the laptop and the phone", held)
	}
	// It comes back, which restarts its clock.
	recent.Hold([]Host{phone, laptop}, nil, start.Add(10*time.Minute), HostGrace)
	if held := recent.Hold([]Host{laptop}, nil, start.Add(39*time.Minute), HostGrace); len(held) != 2 {
		t.Fatalf("29 minutes after it was last listed, held = %+v, want the phone still there", held)
	}
	// Past the grace period it goes.
	if held := recent.Hold([]Host{laptop}, nil, start.Add(40*time.Minute), HostGrace); len(held) != 1 || held[0].Hostname != "laptop" {
		t.Fatalf("after the grace period, held = %+v, want only the laptop", held)
	}
}

func TestRecentHostsDropsAHostWhoseAddressWasTaken(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, time.December, 21, 18, 0, 0, 0, time.UTC)
	old := Host{MAC: "aa:bb:cc:00:00:01", Hostname: "old-tv", Address: netip.MustParseAddr("10.0.7.60")}
	other := Host{MAC: "aa:bb:cc:00:00:03", Hostname: "speaker", Address: netip.MustParseAddr("10.0.7.61")}
	var recent RecentHosts
	recent.Hold([]Host{old, other}, nil, start, HostGrace)

	newcomer := Host{MAC: "aa:bb:cc:00:00:02", Hostname: "new-tv", Address: old.Address}
	if held := recent.Hold([]Host{newcomer, other}, nil, start.Add(time.Minute), HostGrace); len(held) != 2 {
		t.Fatalf("held = %+v, want only the hosts listed now once another host has the old address", held)
	}

	// An unnamed client holding the address counts too.
	recent.Hold([]Host{old, other}, nil, start.Add(2*time.Minute), HostGrace)
	station := Station{MAC: "aa:bb:cc:00:00:04", Address: old.Address}
	if held := recent.Hold([]Host{other}, []Station{station}, start.Add(3*time.Minute), HostGrace); len(held) != 1 {
		t.Fatalf("held = %+v, want the old host dropped once a connected client has its address", held)
	}
}

var (
	graceStart = time.Date(2026, time.December, 28, 9, 0, 0, 0, time.UTC)
	nasIPv6    = netip.MustParseAddr("2001:db8:0:1::10")
)

// reservedNAS is a reserved host, with the IPv6 addresses only the connected
// client list reports.
func reservedNAS(addresses ...netip.Addr) Host {
	host := leasedNAS(addresses...)
	host.Reserved = true
	return host
}

// leasedNAS is the same host without a reservation.
func leasedNAS(addresses ...netip.Addr) Host {
	return Host{MAC: "aa:bb:cc:00:00:10", Hostname: "nas", Address: netip.MustParseAddr("10.0.7.10"), IPv6: addresses}
}

// forEachNAS runs a test against the reserved host and the leased one, since
// both keep their IPv6 addresses on the same terms.
func forEachNAS(t *testing.T, test func(t *testing.T, nas func(...netip.Addr) Host)) {
	t.Helper()
	for name, nas := range map[string]func(...netip.Addr) Host{"reservation": reservedNAS, "lease": leasedNAS} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t, nas)
		})
	}
}

// holdOne syncs one listed host and returns the IPv6 addresses it came back
// with.
func holdOne(t *testing.T, recent *RecentHosts, host Host, after time.Duration) []netip.Addr {
	t.Helper()
	held := recent.Hold([]Host{host}, nil, graceStart.Add(after), HostGrace)
	if len(held) != 1 {
		t.Fatalf("held = %+v, want one host", held)
	}
	return held[0].IPv6
}

func TestRecentHostsKeepsIPv6ThroughOmittedAddresses(t *testing.T) {
	t.Parallel()

	forEachNAS(t, func(t *testing.T, nas func(...netip.Addr) Host) {
		var recent RecentHosts
		holdOne(t, &recent, nas(nasIPv6), 0)
		// Every later sync lists the host without IPv6. That must not restart
		// the clock.
		for minutes := 2; minutes < 30; minutes += 2 {
			if got := holdOne(t, &recent, nas(), time.Duration(minutes)*time.Minute); !slices.Equal(got, []netip.Addr{nasIPv6}) {
				t.Fatalf("after %d minutes IPv6 = %v, want it kept", minutes, got)
			}
		}
		if got := holdOne(t, &recent, nas(), HostGrace); len(got) != 0 {
			t.Fatalf("after the grace period IPv6 = %v, want none", got)
		}
	})
}

func TestRecentHostsRestartsTheIPv6ClockWhenAHostReturns(t *testing.T) {
	t.Parallel()

	forEachNAS(t, func(t *testing.T, nas func(...netip.Addr) Host) {
		var recent RecentHosts
		holdOne(t, &recent, nas(nasIPv6), 0)
		holdOne(t, &recent, nas(), 10*time.Minute)
		holdOne(t, &recent, nas(nasIPv6), 20*time.Minute)
		if got := holdOne(t, &recent, nas(), 49*time.Minute); len(got) != 1 {
			t.Fatalf("29 minutes after it was last seen IPv6 = %v, want it kept", got)
		}
	})
}

func TestRecentHostsReplacesIPv6AtOnce(t *testing.T) {
	t.Parallel()

	forEachNAS(t, func(t *testing.T, nas func(...netip.Addr) Host) {
		rotated := netip.MustParseAddr("2001:db8:0:2::10")
		var recent RecentHosts
		holdOne(t, &recent, nas(nasIPv6), 0)
		if got := holdOne(t, &recent, nas(rotated), time.Minute); !slices.Equal(got, []netip.Addr{rotated}) {
			t.Fatalf("IPv6 = %v, want only the new address", got)
		}

		moved := nas()
		moved.Address = netip.MustParseAddr("10.0.7.11")
		if got := holdOne(t, &recent, moved, 2*time.Minute); len(got) != 0 {
			t.Fatalf("IPv6 after the host moved = %v, want none", got)
		}
	})
}

func TestRecentHostsGivesUpIPv6AnotherDeviceHolds(t *testing.T) {
	t.Parallel()

	forEachNAS(t, func(t *testing.T, nas func(...netip.Addr) Host) {
		kept := netip.MustParseAddr("2001:db8:0:1::11")
		other := Host{MAC: "aa:bb:cc:00:00:20", Hostname: "tablet", Address: netip.MustParseAddr("10.0.7.20"), IPv6: []netip.Addr{nasIPv6}}
		station := Station{MAC: other.MAC, Address: other.Address, IPv6: other.IPv6}
		for name, sync := range map[string]struct {
			hosts    []Host
			stations []Station
		}{
			"listed host":       {[]Host{nas(), other}, nil},
			"unnamed client":    {[]Host{nas()}, []Station{station}},
			"while itself away": {[]Host{other}, nil},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var recent RecentHosts
				holdOne(t, &recent, nas(nasIPv6, kept), 0)
				recent.Hold(sync.hosts, sync.stations, graceStart.Add(time.Minute), HostGrace)
				// The other device leaving does not hand the address back.
				for _, host := range recent.Hold([]Host{nas()}, nil, graceStart.Add(2*time.Minute), HostGrace) {
					if host.Hostname == "nas" && !slices.Equal(host.IPv6, []netip.Addr{kept}) {
						t.Fatalf("IPv6 = %v, want only %v", host.IPv6, kept)
					}
				}
			})
		}
	})
}

// A reservation deleted during an absence holds the host for a fresh grace
// period, but not the IPv6 addresses, which were last seen earlier.
func TestRecentHostsExpiresIPv6BeforeAHostMissingForLess(t *testing.T) {
	t.Parallel()

	var recent RecentHosts
	holdOne(t, &recent, reservedNAS(nasIPv6), 0)
	holdOne(t, &recent, reservedNAS(), 20*time.Minute)
	held := recent.Hold(nil, nil, graceStart.Add(40*time.Minute), HostGrace)
	if len(held) != 1 || len(held[0].IPv6) != 0 {
		t.Fatalf("held = %+v, want the host without IPv6", held)
	}
}

func TestRecentHostsKeepsItsOwnCopyOfIPv6(t *testing.T) {
	t.Parallel()

	listed := []netip.Addr{nasIPv6}
	var recent RecentHosts
	holdOne(t, &recent, reservedNAS(listed...), 0)
	listed[0] = netip.IPv6Unspecified()
	holdOne(t, &recent, reservedNAS(), time.Minute)[0] = netip.IPv6Unspecified()
	if got := holdOne(t, &recent, reservedNAS(), 2*time.Minute); !slices.Equal(got, []netip.Addr{nasIPv6}) {
		t.Fatalf("IPv6 = %v, want %v", got, nasIPv6)
	}
}
