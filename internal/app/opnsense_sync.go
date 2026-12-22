package app

import (
	"log/slog"

	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/opnsense"
	"github.com/drudge/sable/internal/zone"
)

// opnsenseSyncer publishes an OPNsense firewall's networks, DHCP
// reservations, and leases.
type opnsenseSyncer = routerSyncer[config.OPNsense, opnsense.Credentials, opnsense.Options]

// opnsenseRouter reaches an OPNsense firewall through its API.
var opnsenseRouter = routerKind[config.OPNsense, opnsense.Credentials, opnsense.Options]{
	name:          "OPNsense",
	source:        zone.SourceOPNsense,
	noCredentials: "OPNsense API key and secret are not configured",
	settings:      func(configuration config.Config) config.OPNsense { return configuration.OPNsense },
	options:       firewallOptions,
	newReader: func(options opnsense.Options) (routerInventoryReader, error) {
		return opnsense.New(options)
	},
}

func newOPNsenseSyncer(
	configuration routerConfiguration,
	zones routerZoneEditor,
	credentials routerCredentialReader[opnsense.Credentials],
	writable func() bool,
	logger *slog.Logger,
) *opnsenseSyncer {
	return newRouterSyncer(opnsenseRouter, configuration, zones, credentials, writable, logger)
}

func firewallOptions(settings config.OPNsense, credentials opnsense.Credentials) opnsense.Options {
	return opnsense.Options{
		URL:                settings.URL,
		Credentials:        credentials,
		CAFile:             settings.CAFile,
		InsecureSkipVerify: settings.Insecure,
		Timeout:            settings.RequestTimeout(),
	}
}
