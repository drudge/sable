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

// Permits reports whether policy allows a connection to address.
func (policy Policy) Permits(address netip.Addr) bool {
	address = address.Unmap()
	switch {
	case !address.IsValid(), address.IsUnspecified(), thisNetwork.Contains(address),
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
