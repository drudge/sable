package app

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/opnsense"
	"github.com/drudge/sable/internal/querylog"
	"github.com/drudge/sable/internal/zone"
)

func testFirewallSettings(networks ...config.RouterNetwork) config.OPNsense {
	return config.OPNsense{
		RouterSync: config.RouterSync{
			Enabled:  true,
			Interval: config.Duration{Duration: 2 * time.Minute},
			Sources:  []string{"active", "reservations"},
			Networks: networks,
		},
		URL: "https://opnsense.example",
	}
}

func newTestFirewallSyncer(t *testing.T, configuration *stubConfiguration, editor *stubZoneEditor, reader *stubReader, credentials *opnsenseCredentialStore) *opnsenseSyncer {
	t.Helper()
	syncer := newOPNsenseSyncer(configuration, editor, credentials, func() bool { return true },
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	syncer.now = func() time.Time { return syncTestTime }
	syncer.newReader = func(options opnsense.Options) (routerInventoryReader, error) {
		if options.URL != "https://opnsense.example" || options.Credentials.Key != "key" {
			t.Fatalf("reader built with options %+v", options)
		}
		return reader, nil
	}
	return syncer
}

func testFirewallCredentials(t *testing.T) *opnsenseCredentialStore {
	t.Helper()
	store := newOPNsenseCredentialStore(&memoryTSIGVault{values: make(map[string][]byte)})
	if err := store.Replace(t.Context(), opnsense.Credentials{Key: "key", Secret: "secret"}); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestOPNsenseSyncPublishesItsOwnRecords(t *testing.T) {
	editor := &stubZoneEditor{}
	configuration := &stubConfiguration{opnsense: testFirewallSettings(mapping("net-lan", "LAN", "lan.example.net"))}
	syncer := newTestFirewallSyncer(t, configuration, editor, &stubReader{inventory: testInventory()}, testFirewallCredentials(t))

	syncer.runOnce(t.Context())

	if status := syncer.Status(); status.LastError != "" || !status.Enabled || status.Hosts != 1 {
		t.Fatalf("status = %+v", status)
	}
	forward := editor.zone(t, "lan.example.net")
	if got := recordValue(t, forward, "printer.default", "A"); got != "192.168.1.10" {
		t.Fatalf("printer A = %q", got)
	}
	reverse := editor.zone(t, "1.168.192.in-addr.arpa")
	for _, target := range []zone.Zone{forward, reverse} {
		for _, record := range target.Records {
			if record.Type != "SOA" && record.Type != "NS" && record.Source != zone.SourceOPNsense {
				t.Fatalf("%s record %+v is not marked as OPNsense's", target.Name, record)
			}
		}
	}
}

func TestOPNsenseSyncNeedsItsKey(t *testing.T) {
	editor := &stubZoneEditor{}
	configuration := &stubConfiguration{opnsense: testFirewallSettings(mapping("net-lan", "LAN", "lan.example.net"))}
	empty := newOPNsenseCredentialStore(&memoryTSIGVault{values: make(map[string][]byte)})
	syncer := newTestFirewallSyncer(t, configuration, editor, &stubReader{inventory: testInventory()}, empty)

	syncer.runOnce(t.Context())

	if status := syncer.Status(); status.LastError != "OPNsense API key and secret are not configured" {
		t.Fatalf("LastError = %q", status.LastError)
	}
	if len(editor.zones) != 0 {
		t.Fatalf("a sync without a key touched zones: %v", zoneNames(editor.zones))
	}
	if err := empty.Replace(t.Context(), opnsense.Credentials{Key: "key"}); err == nil {
		t.Fatal("a key without its secret was stored")
	}
}

// Two routers that both know a device must not trade its name back and forth
// every sync. Whichever published it first keeps it, and the other says why
// it left the name alone.
func TestRoutersLeaveEachOthersNamesAlone(t *testing.T) {
	editor := &stubZoneEditor{}
	configuration := &stubConfiguration{
		settings: testSettings(mapping("net-lan", "Default", "lan.example.net")),
		opnsense: testFirewallSettings(mapping("net-lan", "LAN", "lan.example.net")),
	}
	configuration.settings.Networks[0].HostnameTemplate = "{{host}}.{{zone}}"
	configuration.opnsense.Networks[0].HostnameTemplate = "{{host}}.{{zone}}"
	reader := &stubReader{inventory: testInventory()}
	unifiSync := newTestSyncer(t, configuration.settings, editor, reader)
	unifiSync.configuration = configuration
	firewallSync := newTestFirewallSyncer(t, configuration, editor, reader, testFirewallCredentials(t))

	unifiSync.runOnce(t.Context())
	firewallSync.runOnce(t.Context())

	var printers []zone.Record
	for _, record := range editor.zone(t, "lan.example.net").Records {
		if record.Name == "printer" {
			printers = append(printers, record)
		}
	}
	if len(printers) != 1 || printers[0].Source != zone.SourceUniFi {
		t.Fatalf("printer records = %+v, want UniFi's alone", printers)
	}
	skipped := firewallSync.Status().Skipped
	if !slices.ContainsFunc(skipped, func(entry string) bool {
		return strings.Contains(entry, "printer.lan.example.net already has a UniFi record")
	}) {
		t.Fatalf("OPNsense skipped %q", skipped)
	}
	reverse := editor.zone(t, "1.168.192.in-addr.arpa")
	for _, record := range reverse.Records {
		if record.Type == "PTR" && record.Source == zone.SourceOPNsense {
			t.Fatalf("OPNsense published a PTR for a name it left alone: %+v", record)
		}
	}

	// A second UniFi run sees OPNsense's records, if any, and changes nothing.
	unifiSync.runOnce(t.Context())
	if status := unifiSync.Status(); status.Added != 0 || status.Removed != 0 || status.LastError != "" {
		t.Fatalf("UniFi's second run = %+v", status)
	}
}

// With nothing mapped and find_devices on, the sync only tells Insights
// which hardware is behind each address, labeled as OPNsense's.
func TestOPNsenseSyncFindsDevicesForInsights(t *testing.T) {
	editor := &stubZoneEditor{}
	settings := testFirewallSettings()
	settings.FindDevices = true
	configuration := &stubConfiguration{opnsense: settings}
	syncer := newTestFirewallSyncer(t, configuration, editor, &stubReader{inventory: testInventory()}, testFirewallCredentials(t))
	var found []querylog.ClientIdentity
	syncer.identities = func(_ context.Context, identities []querylog.ClientIdentity) error {
		found = append(found, identities...)
		return nil
	}

	syncer.runOnce(t.Context())

	if status := syncer.Status(); status.LastError != "" || status.LastSuccess.IsZero() {
		t.Fatalf("status = %+v", status)
	}
	if editor.updates != 0 {
		t.Fatalf("a sync that publishes nothing made %d zone updates", editor.updates)
	}
	if len(found) == 0 {
		t.Fatal("the sync recorded no identities")
	}
	for _, identity := range found {
		if identity.Source != zone.SourceOPNsense || identity.MAC == "" {
			t.Fatalf("identity %+v is not labeled as OPNsense's", identity)
		}
	}
	if !slices.ContainsFunc(found, func(identity querylog.ClientIdentity) bool {
		return identity.Address == "192.168.1.10" && identity.Hostname == "Printer"
	}) {
		t.Fatalf("identities %+v leave out the printer", found)
	}
}
