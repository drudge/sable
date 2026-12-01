package outbound

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestPolicyPermits(t *testing.T) {
	t.Parallel()

	cases := []struct {
		address                     string
		anywhere, local, publicOnly bool
	}{
		{"93.184.216.34", true, true, true},
		{"2606:4700::1111", true, true, true},
		{"127.0.0.1", true, false, false},
		{"::1", true, false, false},
		{"::ffff:127.0.0.1", true, false, false},
		{"10.0.7.88", true, true, false},
		{"192.168.1.10", true, true, false},
		{"fd00::1", true, true, false},
		{"100.101.102.103", true, true, false},
		{"169.254.169.254", false, false, false},
		{"::ffff:169.254.169.254", false, false, false},
		{"fe80::1", false, false, false},
		{"0.0.0.0", false, false, false},
		{"0.1.2.3", false, false, false},
		{"::", false, false, false},
		{"224.0.0.1", false, false, false},
		{"ff02::1", false, false, false},
		// NAT64 and 6to4 reach the IPv4 address inside them (Gemini's
		// third review): 64:ff9b::a9fe:a9fe is the metadata service.
		{"64:ff9b::a9fe:a9fe", false, false, false},
		{"64:ff9b::a9fe:a9fe%eth0", false, false, false},
		{"64:ff9b::7f00:1", true, false, false},
		{"64:ff9b::a00:758", true, true, false},
		{"64:ff9b::5db8:d822", true, true, true},
		{"64:ff9b:1::a9fe:a9fe", true, true, false},
		{"64:ff9b:1::a9fe:a9fe%eth0", true, true, false},
		{"2002:a9fe:a9fe::1", false, false, false},
		{"2002:a9fe:a9fe::1%eth0", false, false, false},
		{"2002:5db8:d822::1", true, true, true},
	}
	for _, test := range cases {
		address := netip.MustParseAddr(test.address)
		for name, check := range map[string]struct {
			policy Policy
			want   bool
		}{
			"Anywhere": {Anywhere, test.anywhere}, "LocalNetwork": {LocalNetwork, test.local}, "PublicOnly": {PublicOnly, test.publicOnly},
		} {
			if got := check.policy.Permits(address); got != check.want {
				t.Errorf("%s.Permits(%s) = %v; want %v", name, test.address, got, check.want)
			}
		}
	}
	for name, policy := range map[string]Policy{"Anywhere": Anywhere, "LocalNetwork": LocalNetwork, "PublicOnly": PublicOnly} {
		if policy.Permits(netip.Addr{}) {
			t.Errorf("%s.Permits(zero) = true; want false", name)
		}
	}
}

// The policy holds for the address dialed, whichever resolver found it. The
// check sits in the dialer, so a redirect is held to it as well.
func TestHTTPClientRefusesWhatThePolicyDoesNot(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("ok"))
	}))
	defer server.Close()
	port := serverPort(t, server)

	sable := &fakeResolver{addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	for name, client := range map[string]*http.Client{
		"through Sable":         HTTPClient(sable, 5*time.Second, LocalNetwork),
		"through the host":      HTTPClient(nil, 5*time.Second, LocalNetwork),
		"an address in the URL": HTTPClient(sable, 5*time.Second, PublicOnly),
	} {
		host := "picture.sable.invalid"
		switch name {
		case "through the host":
			host = "localhost"
		case "an address in the URL":
			host = "127.0.0.1"
		}
		_, err := client.Get("http://" + host + ":" + port + "/")
		if !errors.Is(err, ErrAddressRefused) {
			t.Fatalf("%s: GET = %v; want %v", name, err, ErrAddressRefused)
		}
	}

}
