package routers

import (
	"net/netip"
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
