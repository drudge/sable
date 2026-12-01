package outbound

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// ErrAddressRefused reports a connection the client's Policy does not allow.
var ErrAddressRefused = errors.New("outbound address refused")

// Policy says which addresses a client may connect to. It is checked against
// the address actually dialed, after resolution and on every redirect, so a
// name that resolves somewhere else later cannot get around it.
//
// Link-local addresses (which include the 169.254.169.254 cloud metadata
// service), unspecified addresses and multicast are always refused: nothing
// Sable talks to over HTTP lives there.
type Policy struct {
	// AllowLoopback allows this host's own addresses.
	AllowLoopback bool
	// AllowPrivate allows RFC 1918, unique local and carrier-grade NAT
	// ranges, which is where a homelab's own services live.
	AllowPrivate bool
}

var (
	// Anywhere is for a destination the operator typed, such as a webhook,
	// which may be another service on this host or on the local network.
	Anywhere = Policy{AllowLoopback: true, AllowPrivate: true}
	// LocalNetwork is for a URL a trusted service handed over, such as an
	// identity provider's profile picture, which may live on the local
	// network but has no business reaching this host itself.
	LocalNetwork = Policy{AllowPrivate: true}
	// PublicOnly is for a URL anybody signed in can supply, such as a
	// browser's push endpoint, which is always a public push service.
	PublicOnly = Policy{}
)

// carrierGradeNAT is 100.64.0.0/10 (RFC 6598), which Tailscale also uses.
var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")

// thisNetwork is 0.0.0.0/8, which some stacks treat as this host.
var thisNetwork = netip.MustParsePrefix("0.0.0.0/8")

var (
	// nat64 is the well-known NAT64 prefix (RFC 6052), whose last 32 bits
	// are the IPv4 address a NAT64 gateway connects to: 64:ff9b::a9fe:a9fe
	// is 169.254.169.254.
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
	// localNAT64 is the local-use NAT64 prefix (RFC 8215). Where the IPv4
	// address sits depends on the network's prefix length, so it is treated
	// as the local network.
	localNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")
	// sixToFour is 6to4 (RFC 3056), whose bits 16 to 48 are an IPv4 address.
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// embeddedIPv4 returns the IPv4 address a NAT64 or 6to4 address reaches.
func embeddedIPv4(address netip.Addr) (netip.Addr, bool) {
	bytes := address.As16()
	switch {
	case nat64.Contains(address):
		return netip.AddrFrom4([4]byte(bytes[12:16])), true
	case sixToFour.Contains(address):
		return netip.AddrFrom4([4]byte(bytes[2:6])), true
	}
	return netip.Addr{}, false
}

// Permits reports whether policy allows a connection to address.
func (policy Policy) Permits(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	address = address.Unmap().WithZone("")
	if embedded, ok := embeddedIPv4(address); ok {
		return policy.Permits(embedded)
	}
	switch {
	case localNAT64.Contains(address):
		return policy.AllowPrivate
	case address.IsUnspecified(), thisNetwork.Contains(address),
		address.IsLinkLocalUnicast(), address.IsLinkLocalMulticast(),
		address.IsInterfaceLocalMulticast(), address.IsMulticast():
		return false
	case address.IsLoopback():
		return policy.AllowLoopback
	case address.IsPrivate(), carrierGradeNAT.Contains(address):
		return policy.AllowPrivate
	default:
		return true
	}
}

// control is a net.Dialer Control hook that refuses an address the policy
// does not permit, just before the socket connects.
func (policy Policy) control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrAddressRefused, address)
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil || !policy.Permits(parsed) {
		return fmt.Errorf("%w: %s", ErrAddressRefused, host)
	}
	return nil
}
