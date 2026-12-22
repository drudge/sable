package app

import (
	"bytes"
	"testing"
	"time"

	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/opnsense"
	"github.com/pelletier/go-toml/v2"
)

// A promoted replica has to keep publishing the firewall's hosts, so the
// settings and the API key travel to every node. The key lands in the
// replica's vault, never in its configuration file.
func TestClusterStateCarriesOPNsense(t *testing.T) {
	ctx := t.Context()
	sourceConfiguration := config.Defaults()
	sourceConfiguration.OPNsense = config.OPNsense{
		RouterSync: config.RouterSync{
			Enabled: true, Interval: config.Duration{Duration: 2 * time.Minute}, Sources: []string{"reservations"},
			Networks: []config.RouterNetwork{{ID: "lan", Name: "LAN", Zone: "lan.example.test", Enabled: true}},
		},
		URL: "https://firewall.example.test",
	}
	sourceCredentials := newOPNsenseCredentialStore(&memoryTSIGVault{values: make(map[string][]byte)})
	key := opnsense.Credentials{Key: "api-key", Secret: "api-secret"}
	if err := sourceCredentials.Replace(ctx, key); err != nil {
		t.Fatal(err)
	}
	source := newClusterStateReplicator(newTestConfigurationManager(t, sourceConfiguration), newTestZoneManager(t, nil), nil,
		newTestTSIGStore(), newTestUniFiCredentials(), newTestOIDCSecrets())
	source.setOPNsenseCredentials(sourceCredentials)
	contents, err := source.Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}

	targetManager := newTestConfigurationManager(t, config.Defaults())
	targetCredentials := newOPNsenseCredentialStore(&memoryTSIGVault{values: make(map[string][]byte)})
	target := newClusterStateReplicator(targetManager, newTestZoneManager(t, nil), nil,
		newTestTSIGStore(), newTestUniFiCredentials(), newTestOIDCSecrets())
	target.setOPNsenseCredentials(targetCredentials)
	if err := target.Apply(ctx, contents); err != nil {
		t.Fatal(err)
	}

	got := targetManager.Current().Config.OPNsense
	if got.URL != "https://firewall.example.test" || !got.Runnable() || len(got.Networks) != 1 {
		t.Fatalf("replicated OPNsense = %+v", got)
	}
	if stored, found := targetCredentials.Get(ctx); !found || stored != key {
		t.Fatalf("replica's vault holds %+v, %v", stored, found)
	}
	written, err := toml.Marshal(targetManager.Current().Config)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(written, []byte("api-secret")) || bytes.Contains(written, []byte("api-key")) {
		t.Fatal("the replica's configuration file holds the OPNsense key")
	}
}

// A node that predates OPNsense rejects an [opnsense] section it does not
// know, so a configuration that never set it up must leave it out.
func TestUnusedOPNsenseStaysOutOfTheFile(t *testing.T) {
	written, err := toml.Marshal(config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(written, []byte("opnsense")) {
		t.Fatalf("default configuration mentions OPNsense:\n%s", written)
	}
	contents, err := newClusterStateReplicator(newTestConfigurationManager(t, config.Defaults()), newTestZoneManager(t, nil), nil,
		newTestTSIGStore(), newTestUniFiCredentials(), newTestOIDCSecrets()).Capture(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(contents, []byte("opnsense")) {
		t.Fatal("cluster state mentions OPNsense although it was never set up")
	}
}
