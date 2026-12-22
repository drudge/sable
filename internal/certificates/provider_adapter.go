package certificates

import "github.com/drudge/sable/internal/dnsprovider"

type dnsProvider = dnsprovider.Provider

func newDNSProvider(name string, credentials Credentials) (dnsProvider, error) {
	return dnsprovider.New(name, credentials)
}
