package app

import (
	"log/slog"

	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/unifi"
	"github.com/drudge/sable/internal/zone"
)

// unifiSyncer publishes UniFi networks, reservations, and clients.
type unifiSyncer = routerSyncer[config.UniFi, unifi.Credentials, unifi.Options]

// unifiRouter reaches a UniFi controller.
var unifiRouter = routerKind[config.UniFi, unifi.Credentials, unifi.Options]{
	name:          "UniFi",
	source:        zone.SourceUniFi,
	noCredentials: "UniFi controller credentials are not configured",
	settings:      func(configuration config.Config) config.UniFi { return configuration.UniFi },
	options:       controllerOptions,
	newReader: func(options unifi.Options) (routerInventoryReader, error) {
		return unifi.New(options)
	},
}

func newUniFiSyncer(
	configuration routerConfiguration,
	zones routerZoneEditor,
	credentials routerCredentialReader[unifi.Credentials],
	writable func() bool,
	logger *slog.Logger,
) *unifiSyncer {
	return newRouterSyncer(unifiRouter, configuration, zones, credentials, writable, logger)
}

func controllerOptions(settings config.UniFi, credentials unifi.Credentials) unifi.Options {
	return unifi.Options{
		ControllerURL:      settings.ControllerURL,
		Site:               settings.Site,
		Credentials:        credentials,
		CAFile:             settings.CAFile,
		InsecureSkipVerify: settings.Insecure,
		Timeout:            settings.RequestTimeout(),
	}
}
