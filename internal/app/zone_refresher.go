package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/drudge/sable/internal/dnsserver"
	"github.com/drudge/sable/internal/store"
	"github.com/drudge/sable/internal/zone"
)

const (
	zoneRefreshTick      = time.Second
	notifyCoalesceWindow = 2 * time.Second
	// firstTransferRetry paces retries for a catalog member that has never
	// transferred. Such a zone has no SOA yet, so it has no retry timer of its
	// own to obey.
	firstTransferRetry = time.Minute
)

type zoneRefreshConfiguration interface {
	Current() zone.Snapshot
	UpdateZones(context.Context, func(*[]zone.Zone) error) error
}

type zoneRefreshDNS interface {
	FetchZone(context.Context, string, string, []string, string, string) ([]dnsserver.ZoneRecord, error)
	RefreshZone(context.Context, string, string, []string, string, string, []dnsserver.ZoneRecord) ([]dnsserver.ZoneRecord, bool, error)
	SetZoneExpired(string, bool)
	Notifications() <-chan dnsserver.ZoneNotification
}

// zoneRefreshMarks saves when each managed zone last refreshed, so the expire
// timer survives a restart.
type zoneRefreshMarks interface {
	LoadZoneRefreshes(context.Context) (map[string]store.ZoneRefresh, error)
	SaveZoneRefreshes(context.Context, map[string]store.ZoneRefresh) error
}

type zoneRefreshState struct {
	serial      uint32
	nextAttempt time.Time
	expiresAt   time.Time
	// failures counts the refreshes from the primaries that have failed in a
	// row, the first of them at failingSince, and lastError is the latest
	// one's error. A refresh that works starts the state afresh.
	failures     int
	failingSince time.Time
	lastError    string
}

// failed counts one more refresh that did not work.
func (state *zoneRefreshState) failed(now time.Time, err error) {
	if state.failures == 0 {
		state.failingSince = now
	}
	state.failures++
	state.lastError = err.Error()
}

// zoneRefreshStatus is how refreshing one managed zone from its primaries is
// going, as alerts see it.
type zoneRefreshStatus struct {
	Zone string
	// Failures counts the refreshes that failed in a row, the first of them at
	// FailingSince, and LastError is the latest one's error.
	Failures     int
	FailingSince time.Time
	LastError    string
	// ExpiresAt is when the zone stops answering unless a refresh works. It is
	// zero for a zone that has never transferred.
	ExpiresAt time.Time
}

type zoneRefresher struct {
	configuration zoneRefreshConfiguration
	dns           zoneRefreshDNS
	logger        *slog.Logger
	// mu lets Status read states from another goroutine. Only the refresher's
	// own goroutine changes states, always through track and untrack, which
	// take mu; its own reads need no lock.
	mu         sync.Mutex
	states     map[string]zoneRefreshState
	lastNotify map[string]time.Time
	// marks keeps refreshed, the last refresh of each zone that worked, across
	// restarts. Without it the expire timer starts again with the process.
	marks     zoneRefreshMarks
	refreshed map[string]store.ZoneRefresh
	// leading reports whether this node transfers secondary zones. Only the
	// cluster primary does: replicas get the zones it fetched in the cluster
	// snapshot, and fetching them too would race its copy. Nil means always.
	leading func() bool
}

func newZoneRefresher(configuration zoneRefreshConfiguration, dnsService zoneRefreshDNS, logger *slog.Logger) *zoneRefresher {
	return &zoneRefresher{
		configuration: configuration, dns: dnsService, logger: logger,
		states: make(map[string]zoneRefreshState), lastNotify: make(map[string]time.Time),
	}
}

func (refresher *zoneRefresher) Run(ctx context.Context) {
	ticker := time.NewTicker(zoneRefreshTick)
	defer ticker.Stop()
	refresher.step(ctx, time.Now())
	notifications := refresher.dns.Notifications()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			refresher.step(ctx, now)
		case notification := <-notifications:
			refresher.handleNotification(ctx, notification)
		}
	}
}

func (refresher *zoneRefresher) handleNotification(ctx context.Context, notification dnsserver.ZoneNotification) {
	now := notification.ReceivedAt
	if now.IsZero() {
		now = time.Now()
	}
	if last := refresher.lastNotify[notification.Zone]; !last.IsZero() && now.Sub(last) < notifyCoalesceWindow {
		refresher.logger.Debug("coalesced duplicate zone notification", "zone", notification.Zone, "source", notification.Source)
		return
	}
	refresher.lastNotify[notification.Zone] = now
	state, tracked := refresher.states[notification.Zone]
	if !tracked {
		refresher.step(ctx, now)
		state, tracked = refresher.states[notification.Zone]
	}
	if !tracked {
		return
	}
	state.nextAttempt = now
	refresher.track(notification.Zone, state)
	refresher.logger.Debug("accepted zone notification", "zone", notification.Zone, "source", notification.Source)
	refresher.step(ctx, now)
}

func (refresher *zoneRefresher) step(ctx context.Context, now time.Time) {
	if refresher.leading != nil && !refresher.leading() {
		// A replica serves what the primary transferred, so it neither
		// refreshes nor expires anything itself. Once promoted, it starts
		// tracking each zone on its next step.
		for name := range refresher.states {
			refresher.dns.SetZoneExpired(name, false)
			refresher.untrack(name)
		}
		return
	}
	snapshot := refresher.configuration.Current()
	managed := make(map[string]struct{})
	for _, current := range snapshot.Zones {
		// A consumer catalog is refreshed on the same schedule as a secondary.
		// Applying its new membership happens inside the zone transaction that
		// stores the transferred records.
		if current.Type != "secondary" && current.Type != zone.TypeSecondaryForwarder && current.Type != "stub" && !zone.IsConsumerCatalog(current) {
			continue
		}
		managed[current.Name] = struct{}{}
		if current.Disabled {
			refresher.dns.SetZoneExpired(current.Name, false)
			refresher.untrack(current.Name)
			continue
		}
		if zone.AwaitingFirstTransfer(current) {
			refresher.fetchFirstTransfer(ctx, current, now)
			continue
		}
		soa, timers, err := configuredZoneSOA(current)
		if err != nil {
			refresher.logger.Error("read managed zone SOA", "zone", current.Name, "error", err)
			continue
		}
		state, tracked := refresher.states[current.Name]
		if !tracked || state.serial != soa.Serial {
			state = refresher.resume(ctx, current.Name, soa.Serial, timers, now)
			refresher.track(current.Name, state)
			refresher.dns.SetZoneExpired(current.Name, !now.Before(state.expiresAt))
			continue
		}
		if !now.Before(state.expiresAt) {
			refresher.dns.SetZoneExpired(current.Name, true)
		}
		if now.Before(state.nextAttempt) {
			continue
		}
		records := dnsserverZoneRecords(current.Records)
		updated, changed, refreshErr := refresher.dns.RefreshZone(
			ctx, current.Name, current.Type, current.PrimaryServers, current.PrimaryProtocol, current.TSIGKey, records,
		)
		if refreshErr == nil && changed {
			refreshErr = refresher.storeRecords(ctx, current.Name, updated)
		}
		if refreshErr != nil {
			state.nextAttempt = now.Add(timers.retry)
			state.failed(now, refreshErr)
			refresher.track(current.Name, state)
			if !now.Before(state.expiresAt) {
				refresher.dns.SetZoneExpired(current.Name, true)
			}
			refresher.logger.Warn("managed zone refresh failed", "zone", current.Name, "retry_at", state.nextAttempt, "error", refreshErr)
			continue
		}
		if changed {
			current.Records = configuredZoneRecords(updated)
			soa, timers, err = configuredZoneSOA(current)
			if err != nil {
				refresher.logger.Error("read refreshed zone SOA", "zone", current.Name, "error", err)
				continue
			}
		}
		state = zoneRefreshState{
			serial: soa.Serial, nextAttempt: now.Add(timers.refresh), expiresAt: now.Add(timers.expire),
		}
		refresher.track(current.Name, state)
		refresher.remember(ctx, current.Name, soa.Serial, now)
		refresher.dns.SetZoneExpired(current.Name, false)
		refresher.logger.Debug("managed zone refreshed", "zone", current.Name, "serial", soa.Serial, "changed", changed, "next_refresh", state.nextAttempt)
	}
	for name := range refresher.states {
		if _, found := managed[name]; found {
			continue
		}
		refresher.dns.SetZoneExpired(name, false)
		refresher.untrack(name)
		delete(refresher.lastNotify, name)
	}
	refresher.forgetUnmanaged(ctx, managed)
}

// resume starts tracking a zone from its last refresh that worked, when the
// saved mark still describes the content it holds, so RFC 1035 section 4.3.5's
// refresh and expire timers keep running across a restart. Content the mark
// does not describe, such as an operator's edit, starts the timers now.
func (refresher *zoneRefresher) resume(ctx context.Context, name string, serial uint32, timers soaTimers, now time.Time) zoneRefreshState {
	refresher.loadMarks(ctx)
	since := now
	if mark, found := refresher.refreshed[name]; found && mark.Serial == serial && !mark.RefreshedAt.After(now) {
		since = mark.RefreshedAt
	} else {
		refresher.remember(ctx, name, serial, now)
	}
	return zoneRefreshState{serial: serial, nextAttempt: since.Add(timers.refresh), expiresAt: since.Add(timers.expire)}
}

// loadMarks reads the saved refreshes once. A store that cannot be read leaves
// every zone timing from now, which is how Sable behaved before it saved them.
func (refresher *zoneRefresher) loadMarks(ctx context.Context) {
	if refresher.refreshed != nil {
		return
	}
	refresher.refreshed = make(map[string]store.ZoneRefresh)
	if refresher.marks == nil {
		return
	}
	loaded, err := refresher.marks.LoadZoneRefreshes(ctx)
	if err != nil {
		refresher.logger.Warn("load managed zone refresh times", "error", err)
		return
	}
	if loaded != nil {
		refresher.refreshed = loaded
	}
}

// remember records a refresh of name at serial that worked.
func (refresher *zoneRefresher) remember(ctx context.Context, name string, serial uint32, at time.Time) {
	refresher.loadMarks(ctx)
	refresher.refreshed[name] = store.ZoneRefresh{Serial: serial, RefreshedAt: at}
	refresher.saveMarks(ctx)
}

// forgetUnmanaged drops the marks of zones that are no longer refreshed from a
// primary, including any removed while Sable was stopped.
func (refresher *zoneRefresher) forgetUnmanaged(ctx context.Context, managed map[string]struct{}) {
	refresher.loadMarks(ctx)
	removed := false
	for name := range refresher.refreshed {
		if _, found := managed[name]; !found {
			delete(refresher.refreshed, name)
			removed = true
		}
	}
	if removed {
		refresher.saveMarks(ctx)
	}
}

func (refresher *zoneRefresher) saveMarks(ctx context.Context) {
	if refresher.marks == nil {
		return
	}
	if err := refresher.marks.SaveZoneRefreshes(ctx, refresher.refreshed); err != nil {
		refresher.logger.Warn("save managed zone refresh times", "error", err)
	}
}

// Status reports how refreshing each managed zone is going, in zone order. It
// is safe to call while the refresher runs.
func (refresher *zoneRefresher) Status() []zoneRefreshStatus {
	refresher.mu.Lock()
	defer refresher.mu.Unlock()
	statuses := make([]zoneRefreshStatus, 0, len(refresher.states))
	for name, state := range refresher.states {
		statuses = append(statuses, zoneRefreshStatus{
			Zone: name, Failures: state.failures, FailingSince: state.failingSince,
			LastError: state.lastError, ExpiresAt: state.expiresAt,
		})
	}
	slices.SortFunc(statuses, func(left, right zoneRefreshStatus) int { return strings.Compare(left.Zone, right.Zone) })
	return statuses
}

func (refresher *zoneRefresher) track(name string, state zoneRefreshState) {
	refresher.mu.Lock()
	refresher.states[name] = state
	refresher.mu.Unlock()
}

func (refresher *zoneRefresher) untrack(name string) {
	refresher.mu.Lock()
	delete(refresher.states, name)
	refresher.mu.Unlock()
}

// fetchFirstTransfer pulls the initial content of a zone a catalog provisioned.
// The catalog names the zone but carries none of its records, so the member
// stays empty and unanswerable until this succeeds.
func (refresher *zoneRefresher) fetchFirstTransfer(ctx context.Context, member zone.Zone, now time.Time) {
	if state, tracked := refresher.states[member.Name]; tracked && now.Before(state.nextAttempt) {
		return
	}
	records, err := refresher.dns.FetchZone(
		ctx, member.Name, "secondary", member.PrimaryServers, member.PrimaryProtocol, member.TSIGKey,
	)
	if err == nil {
		err = refresher.storeRecords(ctx, member.Name, records)
	}
	if err != nil {
		// Only the run of failures carries over: a zone awaiting its first
		// transfer has no serial or expiry of its own yet.
		previous := refresher.states[member.Name]
		state := zoneRefreshState{
			nextAttempt: now.Add(firstTransferRetry), failures: previous.failures, failingSince: previous.failingSince,
		}
		state.failed(now, err)
		refresher.track(member.Name, state)
		refresher.logger.Warn("catalog member first transfer failed",
			"zone", member.Name, "catalog", member.CatalogZone, "retry_at", now.Add(firstTransferRetry), "error", err)
		return
	}
	// The zone now carries its own SOA, so the next tick schedules it from the
	// timers the primary published.
	refresher.untrack(member.Name)
	refresher.logger.Info("catalog member transferred", "zone", member.Name, "catalog", member.CatalogZone)
}

func (refresher *zoneRefresher) storeRecords(ctx context.Context, zoneName string, records []dnsserver.ZoneRecord) error {
	return refresher.configuration.UpdateZones(ctx, func(zones *[]zone.Zone) error {
		index := slices.IndexFunc(*zones, func(candidate zone.Zone) bool { return candidate.Name == zoneName })
		if index < 0 {
			return errors.New("zone was removed during refresh")
		}
		current := &(*zones)[index]
		if current.Type != "secondary" && current.Type != zone.TypeSecondaryForwarder && current.Type != "stub" && current.Type != "catalog" {
			return errors.New("zone type changed during refresh")
		}
		candidate := *current
		candidate.Records = configuredZoneRecords(records)
		if candidate.Type == zone.TypeSecondaryForwarder || candidate.Type == "secondary" {
			if err := zone.PrepareTransferredForwarder(&candidate, true); err != nil {
				return err
			}
		}
		*current = candidate
		return nil
	})
}

type soaTimers struct {
	refresh time.Duration
	retry   time.Duration
	expire  time.Duration
}

func configuredZoneSOA(zone zone.Zone) (*dns.SOA, soaTimers, error) {
	for _, record := range zone.Records {
		if record.Name != "@" || !strings.EqualFold(record.Type, "SOA") || record.Disabled {
			continue
		}
		rr, err := dns.NewRR(fmt.Sprintf("%s %d IN SOA %s", dns.Fqdn(zone.Name), record.TTL, record.Value))
		if err != nil {
			return nil, soaTimers{}, err
		}
		soa, ok := rr.(*dns.SOA)
		if !ok {
			return nil, soaTimers{}, errors.New("apex record is not an SOA")
		}
		timers := soaTimers{
			refresh: time.Duration(soa.Refresh) * time.Second,
			retry:   time.Duration(soa.Retry) * time.Second,
			expire:  time.Duration(soa.Expire) * time.Second,
		}
		if timers.refresh <= 0 || timers.retry <= 0 || timers.expire <= 0 {
			return nil, soaTimers{}, errors.New("SOA refresh, retry, and expire must be positive")
		}
		return soa, timers, nil
	}
	return nil, soaTimers{}, errors.New("zone has no active apex SOA")
}

func dnsserverZoneRecords(records []zone.Record) []dnsserver.ZoneRecord {
	result := make([]dnsserver.ZoneRecord, 0, len(records))
	for _, record := range records {
		result = append(result, dnsserver.ZoneRecord{
			Name: record.Name, Type: record.Type, Value: record.Value, TTL: record.TTL,
			Disabled: record.Disabled, ExpiresAt: record.ExpiresAt,
		})
	}
	return result
}

func configuredZoneRecords(records []dnsserver.ZoneRecord) []zone.Record {
	result := make([]zone.Record, 0, len(records))
	for _, record := range records {
		result = append(result, zone.Record{
			Name: record.Name, Type: record.Type, Value: record.Value, TTL: record.TTL,
			Disabled: record.Disabled, ExpiresAt: record.ExpiresAt,
		})
	}
	return result
}
