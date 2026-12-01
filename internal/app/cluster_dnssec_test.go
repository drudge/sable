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
// DNSKEY set the parent's DS did not name. Now the replica never signs: it
// serves exactly the primary's records and, once promoted, signs with the
// primary's keys.
func TestReplicaServesThePrimarysSignaturesUntilPromoted(t *testing.T) {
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

	// Inside the re-sign window the replica still serves the primary's
	// records: re-signing on its own clock would bump the serial and NOTIFY
	// for records the primary never published. It is warned instead.
	now = now.Add(dnssecSignatureLifetime - dnssecResignBefore/2)
	if err := replica.zones.UpdateZones(context.Background(), func(*[]zonemodel.Zone) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(replica.zones.Current().Zones[0].Records, copied.Records) {
		t.Fatal("a replica re-signed the primary's zone")
	}
	if due, err := replica.signer.ZonesNeedingRefresh(context.Background(), replica.zones.Current().Zones); err != nil {
		t.Fatal(err)
	} else if len(due) == 0 {
		t.Fatal("setup: the signatures should be due for a refresh by now")
	}

	// Promoted, it re-signs with the keys it already has, which the
	// parent's DS names.
	replica.signer.leading = func() bool { return true }
	if err := replica.zones.UpdateZones(context.Background(), func(*[]zonemodel.Zone) error { return nil }); err != nil {
		t.Fatal(err)
	}
	resigned := replica.zones.Current().Zones[0]
	if reflect.DeepEqual(resigned.Records, copied.Records) || !slices.Equal(managedDNSKEYs(resigned), managedDNSKEYs(signed)) {
		t.Fatal("a promoted replica did not re-sign with the primary's keys")
	}
	verifySignedTestZone(t, resigned)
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

// The hourly refresher does nothing on a replica, however close the
// signatures are to expiring: no re-sign, no serial bump, no NOTIFY.
func TestDNSSECRefresherSkipsReplicas(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	primary := newDNSSECClusterNode(t, true, &now, dnssecTestZone("ed25519"))
	replica := newDNSSECClusterNode(t, false, &now)
	primary.syncTo(t, replica)
	before := replica.zones.Current()

	now = now.Add(dnssecSignatureLifetime - time.Hour)
	notifier := &recordingNotifier{}
	refreshDNSSECZones(context.Background(), replica.zones, replica.signer, notifier, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if after, notified := replica.zones.Current(), notifier.reset(); after.Revision != before.Revision || len(notified) != 0 {
		t.Fatalf("refresher on a replica: revision %d -> %d, notified %v", before.Revision, after.Revision, notified)
	}

	// On the primary the same refresher re-signs and notifies.
	refreshDNSSECZones(context.Background(), primary.zones, primary.signer, notifier, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if notified := notifier.reset(); len(notified) != 1 {
		t.Fatalf("refresher on the primary notified %v; want one NOTIFY", notified)
	}
}

// A replica warns when the primary's signatures near expiry without fresh
// ones arriving, and says so again once they lapse. The lapse has an ID of
// its own: destinations get each alert ID once, so under the warning's ID
// the escalation never went out (Gemini's third review).
func TestReplicaWarnsBeforeThePrimarysSignaturesExpire(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	primary := newDNSSECClusterNode(t, true, &now, dnssecTestZone("ed25519"))
	replica := newDNSSECClusterNode(t, false, &now)
	primary.syncTo(t, replica)
	source := dnssecReplicaAlertSource{
		node:  func() alertNode { return alertNode{ID: "node-2", Name: "ns2", Clustered: true} },
		zones: func() []zonemodel.Zone { return replica.zones.Current().Zones },
	}
	zone := replica.zones.Current().Zones[0]
	expires, signed := earliestSignatureExpiry(zone)
	if !signed {
		t.Fatal("setup: the replicated zone has no signatures")
	}

	if found, _ := source.Alerts(context.Background(), now); len(found) != 0 {
		t.Fatalf("fresh signatures alerted: %+v", found)
	}
	// The primary would have re-signed at two days out; half a day past that
	// with nothing new is worth a warning.
	found, _ := source.Alerts(context.Background(), expires.Add(-dnssecReplicaWarning+time.Minute))
	if len(found) != 1 || found[0].Kind != "cluster.dnssec-expiring" || found[0].Subject != zone.Name || !found[0].Problem {
		t.Fatalf("near expiry = %+v", found)
	}
	expired, _ := source.Alerts(context.Background(), expires.Add(time.Hour))
	if len(expired) != 1 || expired[0].ID == found[0].ID || expired[0].Headline != zone.Name+" signatures expired" {
		t.Fatalf("after expiry = %+v", expired)
	}
}

// Gemini's third review: a recovery promotion advances every serial while
// the node is still a replica. Unsigned, the new SOA rode with the old
// RRSIG(SOA) until the refresher came round, days later, and validating
// resolvers refused the zone. The replica signs that update with the keys it
// holds.
func TestRecoveryPromotionSignsTheAdvancedSerials(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	primary := newDNSSECClusterNode(t, true, &now, dnssecTestZone("ed25519"))
	replica := newDNSSECClusterNode(t, false, &now)
	primary.syncTo(t, replica)
	before := replica.zones.Current().Zones[0]
	if !zonemodel.OwnsSerial(before) {
		t.Fatal("setup: the test zone's serial should be Sable's")
	}

	if err := replica.replicator.PrepareRecovery(context.Background()); err != nil {
		t.Fatal(err)
	}
	after := replica.zones.Current().Zones[0]
	oldSerial, _ := zonemodel.Serial(before)
	if serial, _ := zonemodel.Serial(after); serial != oldSerial+recoverySerialGap {
		t.Fatalf("serial = %d; want %d", serial, oldSerial+recoverySerialGap)
	}
	verifySignedTestZone(t, after)
	if !slices.Equal(managedDNSKEYs(after), managedDNSKEYs(before)) {
		t.Fatal("recovery signed with keys other than the replicated ones")
	}

	// Outside a recovery, the replica still leaves the zone alone.
	if err := replica.zones.UpdateZones(context.Background(), func(*[]zonemodel.Zone) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(replica.zones.Current().Zones[0].Records, after.Records) {
		t.Fatal("a replica re-signed outside a recovery")
	}
}

// If a replica must promote before the primary's DNSSEC keys ever arrived
// (for example, from an older primary), PrepareRecovery must leave the signed
// zone's SOA intact rather than bumping the serial without re-signing it.
func TestRecoveryPromotionWithoutReplicatedKeysKeepsValidSignatures(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	primary := newDNSSECClusterNode(t, true, &now, dnssecTestZone("ed25519"))
	replica := newDNSSECClusterNode(t, false, &now)
	primary.syncTo(t, replica)

	// Simulate an older primary that replicated the signed zone without keys.
	keyName := dnssecStateSecretName("example.test", "ed25519")
	delete(replica.vault, keyName)
	before := replica.zones.Current().Zones[0]
	oldSerial, _ := zonemodel.Serial(before)

	if err := replica.replicator.PrepareRecovery(context.Background()); err != nil {
		t.Fatal(err)
	}
	after := replica.zones.Current().Zones[0]
	if serial, _ := zonemodel.Serial(after); serial != oldSerial {
		t.Fatalf("serial = %d; want unchanged %d when keys are missing", serial, oldSerial)
	}
	verifySignedTestZone(t, after)
}

type failingDNSSECVault struct{ err error }

func (vault failingDNSSECVault) Get(context.Context, string) ([]byte, error) {
	return nil, vault.err
}

func (vault failingDNSSECVault) Put(context.Context, string, []byte) error {
	return vault.err
}

func TestRecoveryPromotionPropagatesVaultError(t *testing.T) {
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	primary := newDNSSECClusterNode(t, true, &now, dnssecTestZone("ed25519"))
	replica := newDNSSECClusterNode(t, false, &now)
	primary.syncTo(t, replica)

	vaultErr := errors.New("vault unavailable")
	replica.replicator.dnssecKeys = failingDNSSECVault{err: vaultErr}
	if err := replica.replicator.PrepareRecovery(context.Background()); !errors.Is(err, vaultErr) {
		t.Fatalf("PrepareRecovery() error = %v, want %v", err, vaultErr)
	}
}
