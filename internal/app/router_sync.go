package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/dnsname"
	"github.com/drudge/sable/internal/querylog"
	"github.com/drudge/sable/internal/routers"
	"github.com/drudge/sable/internal/zone"
)

// routerSyncTick is the resolution at which a synchronizer notices a changed
// interval or a newly enabled integration. The configured interval controls how
// often the router is actually contacted.
const routerSyncTick = 5 * time.Second

type routerZoneEditor interface {
	Current() zone.Snapshot
	UpdateZones(context.Context, func(*[]zone.Zone) error) error
}

type routerConfiguration interface {
	Current() config.Snapshot
}

// routerSettings is what a synchronizer needs from a router's section of the
// configuration: config.UniFi or config.OPNsense.
type routerSettings interface {
	Runnable() bool
	Router() config.RouterSync
	RequestTimeout() time.Duration
}

// routerCredentials is a router's sealed sign-in.
type routerCredentials interface {
	comparable
	Configured() bool
}

// routerInventoryReader is the router-facing dependency, which tests replace
// with a fixture.
type routerInventoryReader interface {
	Inventory(context.Context) (routers.Inventory, error)
}

// routerCredentialReader hands out the router credentials sealed in the
// secret vault.
type routerCredentialReader[C routerCredentials] interface {
	Get(context.Context) (C, bool)
	Replace(context.Context, C) error
	Clear(context.Context) error
}

// routerKind is what sets one router integration apart from another: what it
// is called, the source its records carry, where its settings live, and how
// to reach it.
type routerKind[S routerSettings, C routerCredentials, O comparable] struct {
	// name is the router's name in logs and messages, such as "UniFi".
	name string
	// source marks the records the synchronizer owns (zone.Record.Source)
	// and labels the client identities it learns.
	source string
	// noCredentials is the error a sync reports before anyone signed in.
	noCredentials string
	settings      func(config.Config) S
	options       func(S, C) O
	newReader     func(O) (routerInventoryReader, error)
}

// routerSyncer publishes a router's networks, reservations, and clients as
// records in the zones the operator mapped them to.
type routerSyncer[S routerSettings, C routerCredentials, O comparable] struct {
	kind          routerKind[S, C, O]
	configuration routerConfiguration
	zones         routerZoneEditor
	credentials   routerCredentialReader[C]
	writable      func() bool
	logger        *slog.Logger
	now           func() time.Time
	// newReader is swapped in tests to avoid contacting a router.
	newReader func(O) (routerInventoryReader, error)
	// identities remembers which hardware address each host address belongs
	// to, so Insights can follow a device across address changes. Nil skips it.
	identities func(context.Context, []querylog.ClientIdentity) error
	// reading keeps the router's networks and connected clients with their
	// traffic, so Insights can find devices that never use Sable. Nil skips
	// it.
	reading func(context.Context, routers.Inventory, time.Time) error
	// notifier tells a changed zone's secondaries to fetch it, so they need
	// not wait for their SOA refresh timer. Nil skips it.
	notifier zoneNotifier
	// notifying tracks NOTIFY rounds still running after a sync returns.
	notifying sync.WaitGroup

	wake chan struct{}
	// dhcpRole is the node's cluster role for DHCP (dhcpClusterRole); nil
	// means outside a cluster. Reserved names yield only where DHCP is
	// served (D38).
	dhcpRole func() string

	mu     sync.Mutex
	status routers.Status

	// reader is the client the sync keeps between runs, built from
	// readerOptions (routerInventory).
	readerMu      sync.Mutex
	reader        routerInventoryReader
	readerOptions O

	// recent keeps a host's records through a short absence from the
	// router's client list (routers.HostGrace).
	recent routers.RecentHosts
}

func newRouterSyncer[S routerSettings, C routerCredentials, O comparable](
	kind routerKind[S, C, O],
	configuration routerConfiguration,
	zones routerZoneEditor,
	credentials routerCredentialReader[C],
	writable func() bool,
	logger *slog.Logger,
) *routerSyncer[S, C, O] {
	return &routerSyncer[S, C, O]{
		kind:          kind,
		configuration: configuration,
		zones:         zones,
		credentials:   credentials,
		writable:      writable,
		logger:        logger,
		now:           time.Now,
		newReader:     kind.newReader,
		wake:          make(chan struct{}, 1),
	}
}

func (syncer *routerSyncer[S, C, O]) settings() S {
	return syncer.kind.settings(syncer.configuration.Current().Config)
}

// Status returns the current synchronizer state for the console.
func (syncer *routerSyncer[S, C, O]) Status() routers.Status {
	syncer.mu.Lock()
	defer syncer.mu.Unlock()
	status := syncer.status
	status.HostsByNetwork = maps.Clone(syncer.status.HostsByNetwork)
	status.Enabled = syncer.settings().Runnable()
	status.Replica = syncer.writable != nil && !syncer.writable()
	return status
}

// SyncNow asks the background loop to run immediately. The status flips to
// running here rather than in the worker so the console reflects the click
// straight away instead of waiting for the next poll.
func (syncer *routerSyncer[S, C, O]) SyncNow() {
	if !syncer.settings().Runnable() {
		return
	}
	syncer.mu.Lock()
	syncer.status.Queue()
	syncer.mu.Unlock()
	select {
	case syncer.wake <- struct{}{}:
	default:
	}
}

// Run drives the synchronizer until the context is cancelled.
func (syncer *routerSyncer[S, C, O]) Run(ctx context.Context) {
	ticker := time.NewTicker(routerSyncTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if syncer.due() {
				syncer.runOnce(ctx)
			}
		case <-syncer.wake:
			syncer.runOnce(ctx)
		}
	}
}

func (syncer *routerSyncer[S, C, O]) due() bool {
	if !syncer.settings().Runnable() {
		return false
	}
	syncer.mu.Lock()
	defer syncer.mu.Unlock()
	next := syncer.status.NextAttempt
	return next.IsZero() || !syncer.now().Before(next)
}

func (syncer *routerSyncer[S, C, O]) runOnce(ctx context.Context) {
	settings := syncer.settings()
	// A replica serves a copy of the primary's zones. Writing here would fight
	// the replication stream, so only the writable node synchronizes. Either way
	// the running flag must be released, or a queued click would spin forever.
	if !settings.Runnable() || (syncer.writable != nil && !syncer.writable()) {
		syncer.mu.Lock()
		syncer.status.Running = false
		syncer.mu.Unlock()
		return
	}
	started := syncer.now()
	syncer.beginAttempt(started)
	plan, hosts, err := syncer.synchronize(ctx, settings, false)
	syncer.finishAttempt(started, settings.Router().Interval.Duration, plan, hosts, err)
	switch {
	case err != nil:
		syncer.logger.Warn(syncer.kind.name+" synchronization failed", "error", err)
	case !plan.Empty():
		syncer.logger.Info(syncer.kind.name+" synchronization applied",
			"hosts", hosts, "zones_created", len(plan.CreatedZones),
			"added", len(plan.Added), "updated", len(plan.Updated), "removed", len(plan.Removed))
	}
}

// Preview computes what a synchronization would do without changing anything.
// The setup wizard renders the result on its review step.
func (syncer *routerSyncer[S, C, O]) Preview(ctx context.Context, settings S) (routers.Plan, error) {
	plan, _, err := syncer.synchronize(ctx, settings, true)
	return plan, err
}

// Inventory reads the router without touching any zone. The wizard uses it to
// test the connection and to list the networks available for mapping.
func (syncer *routerSyncer[S, C, O]) Inventory(ctx context.Context, settings S) (routers.Inventory, error) {
	credentials, err := syncer.storedCredentials(ctx)
	if err != nil {
		return routers.Inventory{}, err
	}
	// The wizard may be trying settings that are not saved yet, so it gets a
	// client of its own rather than replacing the one the sync keeps.
	reader, err := syncer.newReader(syncer.kind.options(settings, credentials))
	if err != nil {
		return routers.Inventory{}, err
	}
	defer closeRouterReader(reader)
	return reader.Inventory(ctx)
}

// storedCredentials returns the sealed credentials, or the error a sync
// reports when nobody has signed in yet.
func (syncer *routerSyncer[S, C, O]) storedCredentials(ctx context.Context) (C, error) {
	var credentials C
	found := false
	if syncer.credentials != nil {
		credentials, found = syncer.credentials.Get(ctx)
	}
	if !found || !credentials.Configured() {
		var none C
		return none, errors.New(syncer.kind.noCredentials)
	}
	return credentials, nil
}

// closeRouterReader lets go of a router client's idle connections, for the
// clients that hold any.
func closeRouterReader(reader routerInventoryReader) {
	if closer, ok := reader.(interface{ Close() }); ok {
		closer.Close()
	}
}

// routerInventory reads the router through the client the sync keeps between
// runs, so connections and the login session carry over instead of a new
// transport being left behind on every run. The client is rebuilt when the
// settings change, and after a failed run in case it is what broke (a
// replaced CA file, say).
//
// A preview passes keep false. It may be trying settings that are not saved
// yet, and replacing the kept client for them would close it under a sync
// that is still using it and leave the next sync to rebuild it again, so a
// preview with different settings reads through a client of its own.
func (syncer *routerSyncer[S, C, O]) routerInventory(ctx context.Context, options O, keep bool) (routers.Inventory, error) {
	syncer.readerMu.Lock()
	if !keep && (syncer.reader == nil || syncer.readerOptions != options) {
		syncer.readerMu.Unlock()
		reader, err := syncer.newReader(options)
		if err != nil {
			return routers.Inventory{}, err
		}
		defer closeRouterReader(reader)
		return reader.Inventory(ctx)
	}
	if syncer.reader == nil || syncer.readerOptions != options {
		if syncer.reader != nil {
			closeRouterReader(syncer.reader)
			syncer.reader = nil
		}
		reader, err := syncer.newReader(options)
		if err != nil {
			syncer.readerMu.Unlock()
			return routers.Inventory{}, err
		}
		syncer.reader, syncer.readerOptions = reader, options
	}
	reader := syncer.reader
	syncer.readerMu.Unlock()

	inventory, err := reader.Inventory(ctx)
	if err != nil {
		syncer.readerMu.Lock()
		if syncer.reader == reader {
			closeRouterReader(reader)
			syncer.reader = nil
		}
		syncer.readerMu.Unlock()
	}
	return inventory, err
}

// PutCredentials seals new router credentials in the vault, replacing
// whatever was stored so switching authentication modes cannot leave a stale
// password behind.
func (syncer *routerSyncer[S, C, O]) PutCredentials(ctx context.Context, credentials C) error {
	if syncer.credentials == nil {
		return errors.New("secret vault is unavailable")
	}
	return syncer.credentials.Replace(ctx, credentials)
}

// ForgetCredentials retires the stored router credentials so removing the
// integration leaves no secret behind.
func (syncer *routerSyncer[S, C, O]) ForgetCredentials(ctx context.Context) error {
	if syncer.credentials == nil {
		return errors.New("secret vault is unavailable")
	}
	syncer.mu.Lock()
	syncer.status = routers.Status{}
	syncer.mu.Unlock()
	return syncer.credentials.Clear(ctx)
}

// StoredCredentials reports the saved credentials so the console can prefill
// the non-secret parts of the connection form.
func (syncer *routerSyncer[S, C, O]) StoredCredentials(ctx context.Context) (C, bool) {
	if syncer.credentials == nil {
		var none C
		return none, false
	}
	return syncer.credentials.Get(ctx)
}

func (syncer *routerSyncer[S, C, O]) beginAttempt(started time.Time) {
	syncer.mu.Lock()
	defer syncer.mu.Unlock()
	syncer.status.Begin(started)
}

func (syncer *routerSyncer[S, C, O]) finishAttempt(started time.Time, interval time.Duration, plan routers.Plan, hosts int, err error) {
	syncer.mu.Lock()
	defer syncer.mu.Unlock()
	finished := syncer.now()
	syncer.status.Finish(started, finished, len(syncer.wake) > 0)
	if err != nil {
		syncer.status.Fail(err, finished.Add(interval))
		return
	}
	syncer.status.Succeed(started, finished.Add(interval))
	syncer.status.Hosts = hosts
	syncer.status.HostsByNetwork = plan.HostsByNetwork
	syncer.status.MissingNetworks = plan.MissingNetworks
	syncer.status.ZonesCreated = len(plan.CreatedZones)
	syncer.status.Added = len(plan.Added)
	syncer.status.Updated = len(plan.Updated)
	syncer.status.Removed = len(plan.Removed)
	if !slices.Equal(syncer.status.Skipped, plan.Skipped) && len(plan.Skipped) > 0 {
		syncer.logger.Warn(syncer.kind.name+" synchronization skipped entries", "count", len(plan.Skipped), "entries", plan.Skipped)
	}
	syncer.status.Skipped = plan.Skipped
}

// synchronize reads the router and reconciles the mapped zones. In preview
// mode it computes the same plan against the current snapshot without writing.
func (syncer *routerSyncer[S, C, O]) synchronize(ctx context.Context, selected S, preview bool) (routers.Plan, int, error) {
	credentials, err := syncer.storedCredentials(ctx)
	if err != nil {
		return routers.Plan{}, 0, err
	}
	inventory, err := syncer.routerInventory(ctx, syncer.kind.options(selected, credentials), !preview)
	if err != nil {
		return routers.Plan{}, 0, err
	}
	settings := selected.Router()
	source := syncer.kind.source
	inventory.Stations = withoutGear(inventory)
	insightsOn := syncer.configuration.Current().Config.Insights.Enabled
	if !preview && syncer.identities != nil && insightsOn {
		if err := syncer.identities(ctx, routerIdentities(inventory, source, syncer.now())); err != nil {
			syncer.logger.Warn("record "+syncer.kind.name+" client identities", "error", err)
		}
	}
	// The reading is only for Insights, so it is kept only while Insights is on.
	if !preview && syncer.reading != nil && insightsOn {
		if err := syncer.reading(ctx, inventory, syncer.now()); err != nil {
			syncer.logger.Warn("record "+syncer.kind.name+" reading", "error", err)
		}
	}
	// A preview shows what the router lists right now and leaves the
	// remembered hosts alone.
	if !preview {
		inventory.Hosts = syncer.recent.Hold(inventory.Hosts, inventory.Stations, syncer.now(), routers.HostGrace)
	}
	desired, skipped, err := desiredRouterRecords(settings, source, inventory)
	if err != nil {
		return routers.Plan{}, 0, err
	}
	skipped = append(skipped, leaveDHCPReservations(desired, dhcpReservedNames(dhcpServedSettings(syncer.configuration.Current().Config.DHCP, syncer.dhcpRole)))...)
	// With no network mapped the sync only finds devices, and must not touch
	// a zone: retiring records is for a mapping that stopped producing them.
	if !settings.Publishes() {
		return routers.Plan{Skipped: skipped, HostsByNetwork: mappedHostCounts(settings, inventory), MissingNetworks: missingRouterNetworks(settings, inventory)}, 0, nil
	}
	var plan routers.Plan
	if preview {
		zones := syncer.zones.Current().Zones
		plan = planRouterZones(&zones, desired, source, syncer.now())
	} else if plan, err = syncer.applyRouterPlan(ctx, desired); err != nil {
		return routers.Plan{}, 0, err
	}
	plan.Skipped = append(skipped, plan.Skipped...)
	plan.HostsByNetwork = mappedHostCounts(settings, inventory)
	plan.MissingNetworks = missingRouterNetworks(settings, inventory)
	plan.Hosts = mappedRouterHosts(settings, plan.HostsByNetwork)
	return plan, plan.Hosts, nil
}

// mappedHostCounts counts the hosts on each network, and also files each
// mapping's count under the ID the mapping was saved with, which can be an
// alias of the network's ID, such as the UUID _id Network 11 reports.
func mappedHostCounts(settings config.RouterSync, inventory routers.Inventory) map[string]int {
	counts := inventory.HostCounts()
	for _, mapping := range settings.Networks {
		if network, known := inventory.NetworkByID(mapping.ID); known && network.ID != mapping.ID {
			counts[mapping.ID] = counts[network.ID]
		}
	}
	return counts
}

// missingRouterNetworks lists the active mappings whose network the router
// did not report, in mapping order.
func missingRouterNetworks(settings config.RouterSync, inventory routers.Inventory) []string {
	var missing []string
	for _, mapping := range settings.ActiveNetworks() {
		if _, known := inventory.NetworkByID(mapping.ID); !known {
			missing = append(missing, mapping.ID)
		}
	}
	return missing
}

// applyRouterPlan writes the desired records, then notifies the secondaries of
// every zone whose serial advanced (RFC 1996 §4.7). NOTIFY runs off the sync
// goroutine, so a slow or unreachable secondary cannot hold up the next sync.
func (syncer *routerSyncer[S, C, O]) applyRouterPlan(ctx context.Context, desired map[string]*desiredZone) (routers.Plan, error) {
	var plan routers.Plan
	var changed []string
	err := syncer.zones.UpdateZones(ctx, func(zones *[]zone.Zone) error {
		before := zoneSerials(*zones)
		plan = planRouterZones(zones, desired, syncer.kind.source, syncer.now())
		changed = advancedZones(before, *zones)
		return nil
	})
	if err != nil || syncer.notifier == nil || len(changed) == 0 {
		return plan, err
	}
	zones := syncer.zones.Current().Zones
	notifyCtx := context.WithoutCancel(ctx)
	syncer.notifying.Go(func() {
		notifyZones(notifyCtx, syncer.notifier, zones, changed, syncer.logger, syncer.kind.name+" sync")
	})
	return plan, nil
}

// mappedRouterHosts totals the hosts on the networks the operator mapped. The
// router also reports devices on networks Sable does not publish, so
// counting every host would leave the summary total larger than the per-network
// rows beneath it and imply records that were never written.
func mappedRouterHosts(settings config.RouterSync, counts map[string]int) int {
	total := 0
	for _, network := range settings.Networks {
		total += counts[network.ID]
	}
	return total
}

// desiredZone collects the records one zone should hold after a sync.
type desiredZone struct {
	name    string
	ttl     uint32
	records []zone.Record
}

// desiredRouterRecords turns the router inventory into the record set each
// mapped zone should contain. Skipped entries are reported so the console can
// explain a device that produced no record.
func desiredRouterRecords(settings config.RouterSync, source string, inventory routers.Inventory) (map[string]*desiredZone, []string, error) {
	plan := routerRecordPlan{settings: settings, source: source, zones: make(map[string]*desiredZone)}
	hostsByNetwork := make(map[string][]routers.Host, len(inventory.Networks))
	for _, host := range inventory.Hosts {
		hostsByNetwork[host.NetworkID] = append(hostsByNetwork[host.NetworkID], host)
	}
	for _, mapping := range settings.ActiveNetworks() {
		template, err := routers.ParseTemplate(mapping.HostnameTemplate)
		if err != nil {
			return nil, nil, fmt.Errorf("network %s: %w", mapping.DisplayName(), err)
		}
		network, known := inventory.NetworkByID(mapping.ID)
		if !known {
			plan.skip("network %s is mapped but the router no longer reports it", mapping.DisplayName())
			continue
		}
		plan.addNetwork(mapping, network, template, hostsByNetwork[network.ID])
	}
	for _, entry := range plan.zones {
		entry.records = dedupeRouterRecords(entry.records)
	}
	sort.Strings(plan.skipped)
	return plan.zones, plan.skipped, nil
}

// routerRecordPlan accumulates the records each zone should hold, and the
// entries that produced none, as desiredRouterRecords walks the inventory.
type routerRecordPlan struct {
	settings config.RouterSync
	source   string
	zones    map[string]*desiredZone
	skipped  []string
}

func (plan *routerRecordPlan) ensure(name string, ttl uint32) *desiredZone {
	existing, found := plan.zones[name]
	if !found {
		existing = &desiredZone{name: name, ttl: ttl}
		plan.zones[name] = existing
	}
	return existing
}

func (plan *routerRecordPlan) skip(format string, arguments ...any) {
	plan.skipped = append(plan.skipped, fmt.Sprintf(format, arguments...))
}

// addNetwork adds the forward record for each synced host on one mapped
// network, and its reverse records when the mapping asks for them.
func (plan *routerRecordPlan) addNetwork(mapping config.RouterNetwork, network routers.Network, template routers.Template, hosts []routers.Host) {
	forward := plan.ensure(mapping.Zone, mapping.TTL)
	reverseZones := make(map[netip.Prefix]string)
	if mapping.Reverse {
		for _, subnet := range network.Subnets {
			name, err := dnsname.ReverseZone(subnet)
			if err != nil {
				plan.skip("subnet %s has no reverse zone: %v", subnet, err)
				continue
			}
			reverseZones[subnet] = name
			plan.ensure(name, mapping.TTL)
		}
	}
	for _, host := range hosts {
		if host.Reserved && !plan.settings.SyncsReservations() {
			continue
		}
		if !host.Reserved && !plan.settings.SyncsActiveClients() {
			continue
		}
		fqdn, err := template.Render(host.Hostname, network.Name, mapping.Zone)
		if err != nil {
			plan.skip("%s (%s): %v", host.Hostname, host.Address, err)
			continue
		}
		recordType := "A"
		if host.Address.Is6() {
			recordType = "AAAA"
		}
		forward.records = append(forward.records, zone.Record{
			Name: routers.RelativeOwner(fqdn, mapping.Zone), Type: recordType,
			Value: host.Address.String(), TTL: mapping.TTL, Source: plan.source,
		})
		if mapping.Reverse {
			plan.addReverse(mapping, reverseZones, host, fqdn)
		}
	}
}

// addReverse adds a PTR record for each of host's addresses that falls in a
// reverse zone the network publishes.
func (plan *routerRecordPlan) addReverse(mapping config.RouterNetwork, reverseZones map[netip.Prefix]string, host routers.Host, fqdn string) {
	for _, address := range hostAddresses(host) {
		reverseZoneName, ok := reverseZoneFor(reverseZones, address)
		if !ok {
			// The router declares IPv4 subnets ahead of time, but
			// the IPv6 prefixes clients actually use arrive by
			// delegation and rotate, so their /64 reverse zones are
			// derived from the addresses in use. An IPv4 address
			// outside every declared subnet stays unpublished.
			if !address.Is6() {
				continue
			}
			prefix, err := address.Prefix(64)
			if err != nil {
				continue
			}
			name, err := dnsname.ReverseZone(prefix)
			if err != nil {
				plan.skip("%s (%s): %v", host.Hostname, address, err)
				continue
			}
			reverseZones[prefix] = name
			plan.ensure(name, mapping.TTL)
			reverseZoneName = name
		}
		reverseName, err := dnsname.ReverseName(address)
		if err != nil {
			plan.skip("%s (%s): %v", host.Hostname, address, err)
			continue
		}
		plan.zones[reverseZoneName].records = append(plan.zones[reverseZoneName].records, zone.Record{
			Name: routers.RelativeOwner(reverseName, reverseZoneName), Type: "PTR",
			Value: fqdn + ".", TTL: mapping.TTL, Source: plan.source,
		})
	}
}

// hostAddresses lists every address a host publishes reverse records for: the
// primary lease or reservation plus each observed IPv6 address.
func hostAddresses(host routers.Host) []netip.Addr {
	addresses := make([]netip.Addr, 0, 1+len(host.IPv6))
	addresses = append(addresses, host.Address)
	for _, address := range host.IPv6 {
		if address != host.Address {
			addresses = append(addresses, address)
		}
	}
	return addresses
}

// reverseZoneFor finds the reverse zone covering an address, preferring the
// most specific subnet when a network carries several.
func reverseZoneFor(zones map[netip.Prefix]string, address netip.Addr) (string, bool) {
	best, bestBits, found := "", -1, false
	for subnet, name := range zones {
		if subnet.Contains(address) && subnet.Bits() > bestBits {
			best, bestBits, found = name, subnet.Bits(), true
		}
	}
	return best, found
}

// leaveDHCPReservations drops each forward record whose name a DHCP
// reservation publishes: a reservation outranks a router's record. The
// host's PTR goes with it, since planRouterZones publishes a PTR only for a name it
// published.
func leaveDHCPReservations(desired map[string]*desiredZone, reserved map[string]bool) []string {
	var skipped []string
	for name, entry := range desired {
		if isReverseZoneName(name) {
			continue
		}
		entry.records = slices.DeleteFunc(entry.records, func(record zone.Record) bool {
			fqdn, err := zone.RecordFQDN(name, record.Name)
			if err != nil || !reserved[fqdn] {
				return false
			}
			skipped = append(skipped, fqdn+" is a DHCP reservation")
			return true
		})
	}
	sort.Strings(skipped)
	return skipped
}

// dedupeRouterRecords drops exact duplicates and keeps one address per owner and
// type, so two devices claiming the same name cannot produce a round-robin the
// operator never asked for. Sorting first makes the winner deterministic.
func dedupeRouterRecords(records []zone.Record) []zone.Record {
	slices.SortFunc(records, func(left, right zone.Record) int {
		if compared := strings.Compare(left.Name, right.Name); compared != 0 {
			return compared
		}
		if compared := strings.Compare(left.Type, right.Type); compared != 0 {
			return compared
		}
		return strings.Compare(left.Value, right.Value)
	})
	result := make([]zone.Record, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for _, record := range records {
		key := record.Name + "\x00" + record.Type
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, record)
	}
	return result
}

// planRouterZones applies the desired record sets to the zone list and reports
// what changed. Records the synchronizer does not own are never touched, so a
// hand-authored record in a mapped zone survives every sync.
//
// Forward zones go first so the reverse zones publish a PTR only for a name
// that really got its address. A PTR whose name does not resolve fails the
// forward-confirmed check RFC 1912 §2.1 asks for, so a host skipped in its
// forward zone is skipped in its reverse zone too.
func planRouterZones(zones *[]zone.Zone, desired map[string]*desiredZone, source string, now time.Time) routers.Plan {
	var plan routers.Plan
	forwardNames, reverseNames := splitZoneNames(desired)
	published := make(map[string]bool)
	for _, name := range forwardNames {
		entry := desired[name]
		target := writableZone(zones, entry, true, now, &plan)
		if target == nil {
			continue
		}
		records := unclaimedRecords(*target, entry.records, source, now, &plan)
		for _, record := range records {
			if fqdn, err := zone.RecordFQDN(name, record.Name); err == nil {
				published[fqdn] = true
			}
		}
		publishSourcedRecords(target, records, source, now, &plan)
	}
	for _, name := range reverseNames {
		entry := desired[name]
		records := publishedPTRs(entry.records, published)
		// A reverse zone left with nothing to publish because its hosts were
		// skipped is not worth creating, but an existing one still needs its
		// stale records retired.
		create := len(records) > 0 || len(entry.records) == 0
		if target := writableZone(zones, entry, create, now, &plan); target != nil {
			publishSourcedRecords(target, records, source, now, &plan)
		}
	}
	retireReverseZones(zones, desired, source, now, &plan)
	return plan
}

// splitZoneNames sorts the desired zones into forward and reverse names,
// each in order.
func splitZoneNames(desired map[string]*desiredZone) (forward, reverse []string) {
	for name := range desired {
		if isReverseZoneName(name) {
			reverse = append(reverse, name)
		} else {
			forward = append(forward, name)
		}
	}
	sort.Strings(forward)
	sort.Strings(reverse)
	return forward, reverse
}

// writableZone finds the zone a desired record set goes into, creating it
// as a primary zone when it does not exist and create allows it. It returns
// nil, with the reason in plan.Skipped, when the zone cannot take records.
func writableZone(zones *[]zone.Zone, entry *desiredZone, create bool, now time.Time, plan *routers.Plan) *zone.Zone {
	index := slices.IndexFunc(*zones, func(candidate zone.Zone) bool { return candidate.Name == entry.name })
	if index < 0 {
		if !create {
			return nil
		}
		created, err := zone.NewPrimary(entry.name, entry.ttl, "", "", now)
		if err != nil {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("zone %s could not be created: %v", entry.name, err))
			return nil
		}
		*zones = append(*zones, created)
		index = len(*zones) - 1
		plan.CreatedZones = append(plan.CreatedZones, entry.name)
	}
	target := &(*zones)[index]
	// Primary and Forwarder zones hold locally authored records; a Forwarder
	// zone answers them itself and forwards every other name. A secondary or
	// stub zone is a copy of another server's data, so writing into it would
	// corrupt that copy.
	if !zone.AcceptsDynamicUpdates(target.Type) {
		plan.Skipped = append(plan.Skipped, fmt.Sprintf("zone %s is a %s zone and cannot hold synchronized records", entry.name, target.Type))
		return nil
	}
	return target
}

// unclaimedRecords drops each desired record whose name is already answered
// by a record the operator wrote, or, for a router, by another router's
// record, and says why in plan.Skipped. Routers rank equally, so the one that
// published a name first keeps it rather than two of them trading it back and
// forth every sync.
func unclaimedRecords(target zone.Zone, records []zone.Record, source string, now time.Time, plan *routers.Plan) []zone.Record {
	claims := zone.AddressClaims(target, now)
	held := make(map[string]string)
	if zone.IsRouterSource(source) {
		for _, record := range target.Records {
			if record.Source == source || !zone.IsRouterSource(record.Source) {
				continue
			}
			if fqdn, err := zone.RecordFQDN(target.Name, record.Name); err == nil {
				held[fqdn] = record.Source
			}
		}
	}
	if len(claims) == 0 && len(held) == 0 {
		return records
	}
	kept := make([]zone.Record, 0, len(records))
	for _, record := range records {
		fqdn, err := zone.RecordFQDN(target.Name, record.Name)
		if err != nil {
			kept = append(kept, record)
			continue
		}
		if claimed, found := claims[fqdn]; found {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s already has a hand-authored %s record", fqdn, claimed))
			continue
		}
		if holder, found := held[fqdn]; found {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s already has a %s record", fqdn, zone.SourceLabel(holder)))
			continue
		}
		kept = append(kept, record)
	}
	return kept
}

// publishedPTRs keeps the PTR records whose target name was published.
func publishedPTRs(records []zone.Record, published map[string]bool) []zone.Record {
	kept := make([]zone.Record, 0, len(records))
	for _, record := range records {
		if published[strings.TrimSuffix(strings.ToLower(record.Value), ".")] {
			kept = append(kept, record)
		}
	}
	return kept
}

// publishSourcedRecords lists a zone's records in the plan and replaces the
// records with source by them, advancing the serial only when something
// changed, so an unchanged sync never publishes a revision.
func publishSourcedRecords(target *zone.Zone, records []zone.Record, source string, now time.Time, plan *routers.Plan) {
	for _, record := range records {
		plan.Publishing = append(plan.Publishing, planRecord(target.Name, record))
	}
	if applySourcedRecords(target, records, source, plan) {
		zone.AdvanceSerial(target, now)
	}
}

// retireReverseZones clears synchronized records from reverse zones the
// mapping no longer produces. Reverse zones are derived from the addresses in
// use, and delegated IPv6 prefixes come and go with the upstream, so a prefix
// that disappears would otherwise strand its synchronized PTR records forever.
// The zone itself stays behind because the operator may have added records of
// their own.
func retireReverseZones(zones *[]zone.Zone, desired map[string]*desiredZone, source string, now time.Time, plan *routers.Plan) {
	for index := range *zones {
		target := &(*zones)[index]
		if !zone.AcceptsDynamicUpdates(target.Type) || !isReverseZoneName(target.Name) {
			continue
		}
		if _, wanted := desired[target.Name]; wanted {
			continue
		}
		if applySourcedRecords(target, nil, source, plan) {
			zone.AdvanceSerial(target, now)
		}
	}
}

// isReverseZoneName reports whether a zone holds reverse mappings.
func isReverseZoneName(name string) bool {
	return strings.HasSuffix(name, ".in-addr.arpa") || strings.HasSuffix(name, ".ip6.arpa")
}

// applySourcedRecords replaces the records one synchronizer owns, those with
// its source, in one zone and reports whether anything changed.
func applySourcedRecords(target *zone.Zone, desired []zone.Record, source string, plan *routers.Plan) bool {
	existing := make(map[string]zone.Record)
	retained := make([]zone.Record, 0, len(target.Records))
	for _, record := range target.Records {
		if record.Source != source {
			retained = append(retained, record)
			continue
		}
		existing[record.Name+"\x00"+record.Type] = record
	}
	changed := false
	for _, record := range desired {
		key := record.Name + "\x00" + record.Type
		previous, found := existing[key]
		switch {
		case !found:
			plan.Added = append(plan.Added, planRecord(target.Name, record))
			changed = true
		case previous.Value != record.Value || previous.TTL != record.TTL:
			plan.Updated = append(plan.Updated, planRecord(target.Name, record))
			changed = true
		}
		delete(existing, key)
	}
	removed := make([]routers.PlanRecord, 0, len(existing))
	for _, record := range existing {
		removed = append(removed, planRecord(target.Name, record))
		changed = true
	}
	slices.SortFunc(removed, comparePlanRecords)
	plan.Removed = append(plan.Removed, removed...)
	if !changed {
		return false
	}
	target.Records = append(retained, desired...)
	return true
}

func planRecord(zoneName string, record zone.Record) routers.PlanRecord {
	return routers.PlanRecord{Zone: zoneName, Name: record.Name, Type: record.Type, Value: record.Value}
}

func comparePlanRecords(left, right routers.PlanRecord) int {
	if compared := strings.Compare(left.Zone, right.Zone); compared != 0 {
		return compared
	}
	if compared := strings.Compare(left.Name, right.Name); compared != 0 {
		return compared
	}
	if compared := strings.Compare(left.Type, right.Type); compared != 0 {
		return compared
	}
	return strings.Compare(left.Value, right.Value)
}

// withoutGear leaves the router's own devices out of its connected clients. They are network hardware, not devices that should ask Sable.
func withoutGear(inventory routers.Inventory) []routers.Station {
	gear := make(map[string]bool, len(inventory.Gear))
	for _, host := range inventory.Gear {
		gear[host.MAC] = true
	}
	return slices.DeleteFunc(slices.Clone(inventory.Stations), func(station routers.Station) bool { return gear[station.MAC] })
}

// routerIdentities ties every address the router reported to its host's
// hardware address and name, for its clients and its own gear alike. A
// connected client without a publishable name still ties its addresses to
// its hardware.
func routerIdentities(inventory routers.Inventory, source string, now time.Time) []querylog.ClientIdentity {
	identities := make([]querylog.ClientIdentity, 0, len(inventory.Hosts)+len(inventory.Gear)+len(inventory.Stations))
	add := func(hosts []routers.Host) {
		for _, host := range hosts {
			// Hardware whose type the router vouches for, such as a UniFi
			// switch, UPS, or UNAS, is labeled with the source and that
			// type, so Insights can state it as a fact.
			source := source
			if kind := host.DeviceType(); kind != "" {
				source += "-" + kind
			}
			addresses := append([]netip.Addr{host.Address}, host.IPv6...)
			for _, address := range addresses {
				if !address.IsValid() || host.MAC == "" {
					continue
				}
				identities = append(identities, querylog.ClientIdentity{
					Address: address.Unmap().WithZone("").String(), MAC: host.MAC,
					Source: source, Hostname: host.Hostname, SeenAt: now,
					Kind: host.Fingerprint, KindConfidence: host.FingerprintConfidence, KindSet: host.FingerprintSet,
				})
			}
		}
	}
	add(inventory.Hosts)
	add(inventory.Gear)
	named := make(map[string]bool, len(inventory.Hosts))
	for _, host := range inventory.Hosts {
		named[host.MAC] = true
	}
	for _, station := range inventory.Stations {
		if named[station.MAC] {
			continue
		}
		for _, address := range station.Addresses() {
			identities = append(identities, querylog.ClientIdentity{
				Address: address.Unmap().WithZone("").String(), MAC: station.MAC,
				Source: source, Hostname: station.Name, SeenAt: now,
			})
		}
	}
	return identities
}
