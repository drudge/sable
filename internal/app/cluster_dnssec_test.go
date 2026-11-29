package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/drudge/sable/internal/config"
	dnssecstate "github.com/drudge/sable/internal/dnssec"
	zonemodel "github.com/drudge/sable/internal/zone"
)

// dnssecClusterNode is one member's signer, vault, zones and replicator.
type dnssecClusterNode struct {
	vault      memoryDNSSECVault
	signer     *dnssecSigner
	zones      *zonemodel.Manager
	replicator *clusterStateReplicator
}

func newDNSSECClusterNode(t *testing.T, leading bool, now *time.Time, zones ...zonemodel.Zone) *dnssecClusterNode {
	t.Helper()
	node := &dnssecClusterNode{vault: memoryDNSSECVault{}}
	node.signer = newDNSSECSigner(node.vault)
	node.signer.now = func() time.Time { return *now }
	node.signer.leading = func() bool { return leading }
	node.signer.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	manager, err := zonemodel.NewManager(context.Background(), &clusterStateZoneRepository{zones: zones}, node.signer.Prepare, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	node.zones = manager
	node.replicator = newClusterStateReplicator(newTestConfigurationManager(t, config.Defaults()), manager, nil, newTestTSIGStore(), newTestUniFiCredentials(), newTestOIDCSecrets())
	node.replicator.setDNSSECKeys(node.vault)
	return node
}

func (node *dnssecClusterNode) syncTo(t *testing.T, replica *dnssecClusterNode) {
	t.Helper()
	contents, err := node.replicator.Capture(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.replicator.Apply(context.Background(), contents); err != nil {
		t.Fatal(err)
	}
}

func managedDNSKEYs(zone zonemodel.Zone) []string {
	keys := make([]string, 0)
	for _, record := range zone.Records {
		if record.Comments == dnssecGeneratedComment && record.Type == "DNSKEY" {
			keys = append(keys, record.Value)
		}
	}
	slices.Sort(keys)
	return keys
}

// The audit's #14: every node made its own keys, so a replica published a
// DNSKEY set the parent's DS did not name. Now the replica signs with the
// primary's keys, serves exactly the primary's records, and settles there.
func TestReplicaSignsWithThePrimarysKeys(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	primary := newDNSSECClusterNode(t, true, &now, dnssecTestZone("ed25519"))
	replica := newDNSSECClusterNode(t, false, &now)

	primary.syncTo(t, replica)
	signed, copied := primary.zones.Current().Zones[0], replica.zones.Current().Zones[0]
	if keys := managedDNSKEYs(signed); len(keys) != 2 || !slices.Equal(keys, managedDNSKEYs(copied)) {
		t.Fatalf("replica DNSKEYs = %v; want the primary's %v", managedDNSKEYs(copied), keys)
	}
	if !reflect.DeepEqual(signed.Records, copied.Records) {
		t.Fatal("replica re-signed a zone whose signatures were current")
	}
	verifySignedTestZone(t, copied)

	// Hours later the replica re-signs on its own with the same keys, as it
	// must while the primary is unreachable.
	now = now.Add(dnssecSignatureLifetime)
	if err := replica.zones.UpdateZones(context.Background(), func(*[]zonemodel.Zone) error { return nil }); err != nil {
		t.Fatal(err)
	}
	resigned := replica.zones.Current().Zones[0]
	if reflect.DeepEqual(resigned.Records, copied.Records) || !slices.Equal(managedDNSKEYs(resigned), managedDNSKEYs(signed)) {
		t.Fatal("replica did not re-sign expiring signatures with the primary's keys")
	}
}

// A replica with no key state serves what the primary signed as it came, or
// the zone unsigned, and never makes a key.
func TestReplicaWithoutKeysMakesNone(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	replica := newDNSSECClusterNode(t, false, &now, dnssecTestZone("ed25519"))
	if len(replica.vault) != 0 || hasManagedDNSSECRecords(replica.zones.Current().Zones[0].Records) {
		t.Fatal("a replica without keys made some")
	}

	// A primary that predates key replication sends signed zones and no keys.
	older := newDNSSECClusterNode(t, true, &now, dnssecTestZone("ed25519"))
	older.replicator.dnssecKeys = nil
	older.syncTo(t, replica)
	if len(replica.vault) != 0 {
		t.Fatal("a replica made keys for a zone the primary signed")
	}
	if !reflect.DeepEqual(replica.zones.Current().Zones[0].Records, older.zones.Current().Zones[0].Records) {
		t.Fatal("the primary's signed records were not served as they came")
	}
	if due, err := replica.signer.ZonesNeedingRefresh(context.Background(), replica.zones.Current().Zones); err != nil || len(due) != 0 {
		t.Fatalf("a replica without keys wants to re-sign %v (%v)", due, err)
	}
}

// Only the primary moves keys through their lifecycle. A rollover there
// reaches the replica, which never advances or rolls keys itself.
func TestReplicaFollowsThePrimarysRollover(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	primary := newDNSSECClusterNode(t, true, &now, dnssecTestZone("ed25519"))
	replica := newDNSSECClusterNode(t, false, &now)
	primary.syncTo(t, replica)
	zone := replica.zones.Current().Zones[0]

	if err := replica.signer.RequestRollover(context.Background(), zone, dnssecstate.RoleZSK); err == nil {
		t.Fatal("a replica started a rollover")
	}
	before := slices.Clone(replica.vault[dnssecStateSecretName(zone.Name, zone.DNSSECAlgorithm)])
	now = now.Add(zone.ZSKLifetime.Duration + 48*time.Hour)
	if due, err := replica.signer.keyLifecycleDue(context.Background(), zone); err != nil || due {
		t.Fatalf("replica lifecycle due = %v, %v", due, err)
	}
	if err := replica.zones.UpdateZones(context.Background(), func(*[]zonemodel.Zone) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if after := replica.vault[dnssecStateSecretName(zone.Name, zone.DNSSECAlgorithm)]; !slices.Equal(before, after) {
		t.Fatal("a replica advanced its key state")
	}

	// The primary's own clock starts the ZSK rollover; the replica follows.
	if err := primary.zones.UpdateZones(context.Background(), func(*[]zonemodel.Zone) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(managedDNSKEYs(primary.zones.Current().Zones[0])) != 3 {
		t.Fatalf("primary DNSKEYs after the rollover started = %v", managedDNSKEYs(primary.zones.Current().Zones[0]))
	}
	primary.syncTo(t, replica)
	if !slices.Equal(managedDNSKEYs(replica.zones.Current().Zones[0]), managedDNSKEYs(primary.zones.Current().Zones[0])) {
		t.Fatal("the replica did not publish the primary's new ZSK")
	}
}

// A primary that predates key replication says nothing about keys, so a
// replica that already signs with keys of its own keeps them.
func TestOlderPrimaryLeavesReplicaKeysAlone(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	own := newDNSSECClusterNode(t, true, &now, dnssecTestZone("ed25519"))
	replica := newDNSSECClusterNode(t, false, &now)
	for name, value := range own.vault {
		replica.vault[name] = value
	}
	older := newDNSSECClusterNode(t, true, &now, dnssecTestZone("ed25519"))
	older.replicator.dnssecKeys = nil
	older.syncTo(t, replica)
	for name, value := range own.vault {
		if !slices.Equal(replica.vault[name], value) {
			t.Fatalf("replica key state %s changed", name)
		}
	}
}

// Secondary zones are transferred by the primary alone; a replica serves the
// copy that reaches it in the snapshot and starts transferring once promoted.
func TestZoneRefresherRunsOnlyWhileLeading(t *testing.T) {
	zone := managedTestZone()
	configuration := &refreshTestConfiguration{snapshot: zonemodel.Snapshot{Zones: []zonemodel.Zone{zone}}}
	dnsService := &refreshTestDNS{err: errors.New("primary unavailable"), expired: make(map[string]bool)}
	refresher := newZoneRefresher(configuration, dnsService, slog.New(slog.NewTextHandler(io.Discard, nil)))
	leading := true
	refresher.leading = func() bool { return leading }
	started := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	refresher.step(context.Background(), started)
	refresher.step(context.Background(), started.Add(20*time.Second))
	if !dnsService.expired[zone.Name] {
		t.Fatal("the leading node did not expire a zone it could not refresh")
	}

	leading = false
	calls := dnsService.calls
	refresher.step(context.Background(), started.Add(40*time.Second))
	if dnsService.calls != calls || dnsService.expired[zone.Name] || len(refresher.Status()) != 0 {
		t.Fatalf("a replica refreshed or kept expiring: calls %d→%d, expired %v", calls, dnsService.calls, dnsService.expired[zone.Name])
	}

	leading = true
	refresher.step(context.Background(), started.Add(60*time.Second))
	if len(refresher.Status()) != 1 {
		t.Fatal("a promoted node did not start tracking its secondary zone")
	}
}
