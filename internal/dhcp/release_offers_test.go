package dhcp

import (
	"net"
	"net/netip"
	"testing"

	"github.com/drudge/sable/internal/config"
)

// A RELEASE names its client and address in fields anyone can fill in, so
// one only counts when it came from the address it gives up (RFC 2131
// §4.4.6). Before, a forged one from another subnet, or one carrying a
// made-up giaddr, cut the client off.
func TestReleaseOnlyFromTheReleasedAddress(t *testing.T) {
	release := func(bound netip.Addr) Packet {
		packet := clientPacket(Release, testMAC, ourServerID())
		packet.CIAddr = bound
		return packet
	}
	for name, from := range map[string]func(bound netip.Addr) netip.Addr{
		"another host":      func(netip.Addr) netip.Addr { return netip.MustParseAddr("10.0.7.66") },
		"another subnet":    func(netip.Addr) netip.Addr { return netip.MustParseAddr("192.168.50.9") },
		"a forged relay":    func(netip.Addr) netip.Addr { return netip.MustParseAddr("10.0.7.1") },
		"no address at all": func(netip.Addr) netip.Addr { return netip.IPv4Unspecified() },
	} {
		t.Run(name, func(t *testing.T) {
			engine := newTestEngine(t, nil)
			bound := bind(t, engine, testMAC)
			link := testLink
			link.From = from(bound)
			if result := engine.Handle(testNow, release(bound), link); len(result.Save) != 0 {
				t.Fatalf("RELEASE from %s saved %+v", link.From, result.Save)
			}
			if engine.leases[bound].State != LeaseActive {
				t.Fatalf("lease is %s, want still active", engine.leases[bound].State)
			}
		})
	}
	engine := newTestEngine(t, nil)
	bound := bind(t, engine, testMAC)
	link := testLink
	link.From = bound
	if result := engine.Handle(testNow, release(bound), link); len(result.Save) != 1 || result.Save[0].State != LeaseReleased {
		t.Fatalf("RELEASE from the client's own address = %+v, want the lease released", result)
	}
}

// Whether an address is promised to someone else is one lookup in an index
// of offers by address. It has to agree with the offers themselves: an open
// offer keeps the address from others, an expired or withdrawn one doesn't.
func TestOfferIndexTracksTheOffers(t *testing.T) {
	engine := newTestEngine(t, nil)
	first := engine.Handle(testNow, clientPacket(Discover, testMAC), testLink)
	if first.Reply == nil {
		t.Fatalf("no OFFER: %s", first.Drop)
	}
	offered := first.Reply.YIAddr
	other := net.HardwareAddr{0, 0x22, 0, 0, 0, 1}
	asked := engine.Handle(testNow, clientPacket(Discover, other, addrOption(optionRequestedIP, offered.String())), testLink)
	if asked.Reply == nil || asked.Reply.YIAddr == offered {
		t.Fatalf("second client was offered %v, the address already promised", asked.Reply)
	}
	later := testNow.Add(offerHold + 1)
	expired := engine.Handle(later, clientPacket(Discover, net.HardwareAddr{0, 0x22, 0, 0, 0, 2}, addrOption(optionRequestedIP, offered.String())), testLink)
	if expired.Reply == nil || expired.Reply.YIAddr != offered {
		t.Fatalf("address of an expired offer not offered again: %+v", expired)
	}
	for ref, pending := range engine.offers {
		if holder, found := engine.offered[pending.address]; found && holder != ref && later.Before(engine.offers[holder].expires) && later.Before(pending.expires) {
			t.Fatalf("%s is open to both %v and %v", pending.address, ref, holder)
		}
	}
	for address, holder := range engine.offered {
		if engine.offers[holder].address != address {
			t.Fatalf("index sends %s to %v, whose offer is %s", address, holder, engine.offers[holder].address)
		}
	}
}

// BenchmarkDiscoverIntoAFullPool is a DISCOVER flood's worst case: a /20 pool
// with every address leased and the scope's offer cap reached, so the walk
// visits every address. Checking each against every offer made this cost
// pool size times maxOffersPerScope under the engine's lock.
func BenchmarkDiscoverIntoAFullPool(b *testing.B) {
	enabled := true
	settings := config.DHCPScope{
		ID: "big", Name: "Big", Subnet: "10.8.0.0/20", Enabled: &enabled,
		Lease:  config.Duration{Duration: 3600_000_000_000},
		Ranges: []config.DHCPRange{{Start: "10.8.0.10", End: "10.8.15.250", Node: "node-a"}},
	}
	dhcp := config.DHCP{Enabled: true, Scopes: []config.DHCPScope{settings}}
	if err := dhcp.Validate(); err != nil {
		b.Fatal(err)
	}
	engine, err := New(dhcp, "node-a")
	if err != nil {
		b.Fatal(err)
	}
	link := Meta{Interface: "eth0", Addrs: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/20")}}
	compiled := engine.scopes[0]
	for index := range uint64(4081) {
		address := compiled.nth(index)
		if index < maxOffersPerScope {
			engine.putOffer(clientRef{compiled.id, address.String()}, offer{address: address, expires: testNow.Add(offerHold)})
			continue
		}
		engine.remember(Lease{NodeID: "node-a", Address: address, ScopeID: compiled.id, ClientKey: address.String(),
			State: LeaseActive, BoundAt: testNow, ExpiresAt: testNow.Add(3600_000_000_000)})
	}
	packet := clientPacket(Discover, net.HardwareAddr{0, 0x44, 0, 0, 0, 1})
	b.ResetTimer()
	for range b.N {
		engine.Handle(testNow, packet, link)
	}
}
