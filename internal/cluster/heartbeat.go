package cluster

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	syncPath           = "/api/v1/cluster/sync"
	syncInterval       = time.Second
	heartbeatFreshness = 5 * time.Second
	heartbeatClockSkew = 30 * time.Second
	maximumSyncBytes   = 64 << 20
)

type Heartbeat struct {
	Update            *NodeUpdateStatus `json:"update,omitempty"`
	NodeID            string            `json:"node_id"`
	Name              string            `json:"name,omitempty"`
	AdvertiseURL      string            `json:"advertise_url,omitempty"`
	TrustAnchor       string            `json:"trust_anchor,omitempty"`
	Version           string            `json:"version,omitempty"`
	Addresses         []string          `json:"addresses,omitempty"`
	AppliedGeneration uint64            `json:"applied_generation"`
	StateDigest       string            `json:"state_digest,omitempty"`
	UpSince           time.Time         `json:"up_since"`
	SentAt            time.Time         `json:"sent_at"`
	// Alerts is the replica's own alerts as a JSON list, carried only to a
	// primary that advertised it takes them, and only when they changed or
	// once a minute. A heartbeat that carries a list replaces what the primary
	// knew, even when it lists nothing. The list crosses as raw JSON because
	// the primary refuses heartbeat fields it does not know: an alert that
	// gains a field in a later release still reaches an older primary.
	Alerts json.RawMessage `json:"alerts,omitempty"`
	// Lookups is, for each client address that asked the replica something
	// lately, when it last did, as a JSON object of Unix seconds. It is
	// carried only to a primary that advertised it takes them.
	Lookups json.RawMessage `json:"lookups,omitempty"`
	// Forwarders is a compact per-forwarder snapshot of the replica's stats,
	// carried only to a primary that advertised it takes them. It crosses as
	// raw JSON for the same reason alerts do: an entry that gains a field in
	// a later release still reaches an older primary.
	Forwarders json.RawMessage `json:"forwarders,omitempty"`
	// Leases is what the replica holds of every node's DHCP leases and its
	// own leases the primary lacks, carried only to a primary that
	// advertised it mirrors them.
	Leases *LeaseReport `json:"leases,omitempty"`
	// Primary is set only on a primary's probe of another member, and says
	// the sender leads in that term. A member that does not know the field
	// refuses the probe, which leaves its own role alone.
	Primary *PrimaryClaim `json:"primary,omitempty"`
	// ClockChallenge answers the challenge a primary sent with its last
	// refusal of this member for its clock. It is signed with the rest, so
	// the primary knows the member is up now and not replayed (D109). It is
	// sent only to a primary that issued one.
	ClockChallenge string `json:"clock_challenge,omitempty"`
}

type SyncConfiguration struct {
	FormatVersion  int            `json:"format_version"`
	ClusterID      string         `json:"cluster_id"`
	ClusterDomain  string         `json:"cluster_domain"`
	Generation     uint64         `json:"generation"`
	Term           uint64         `json:"term,omitempty"`
	UpdatedAt      time.Time      `json:"updated_at"`
	PrimaryID      string         `json:"primary_id"`
	StatusKey      string         `json:"status_key"`
	StateDigest    string         `json:"state_digest,omitempty"`
	StateSnapshot  []byte         `json:"state_snapshot,omitempty"`
	Members        []Member       `json:"members"`
	UpdateCommand  *UpdateCommand `json:"update_command,omitempty"`
	UpdateProtocol int            `json:"update_protocol,omitempty"`
	PQCertificates bool           `json:"pq_certificates,omitempty"`
	AlertProtocol  int            `json:"alert_protocol,omitempty"`
	LookupProtocol int            `json:"lookup_protocol,omitempty"`
	// ForwarderProtocol is set by a primary that takes replicas' forwarder
	// summaries in their heartbeats. A replica that does not know the field
	// sends none.
	ForwarderProtocol int `json:"forwarder_protocol,omitempty"`
	// ClientIdentities is a batch of the lead's client identities as a JSON
	// list, handed to a replica once a minute. A replica that does not know
	// the field passes over it.
	ClientIdentities json.RawMessage `json:"client_identities,omitempty"`
	// AttachedNetworks lists the lead's IPv6 networks, which a replica's
	// private recursion admits too. A replica that does not know the field
	// passes over it.
	AttachedNetworks json.RawMessage `json:"attached_networks,omitempty"`
	// LeaseProtocol is set by a primary that mirrors DHCP leases, and
	// Leases is its side of the mirror. A replica that does not know the
	// fields passes over them.
	LeaseProtocol int          `json:"lease_protocol,omitempty"`
	Leases        *LeaseReport `json:"leases,omitempty"`
}

type nodeTelemetry struct {
	heartbeat Heartbeat
	received  time.Time
}

func (service *Service) StartMonitoring(ctx context.Context) {
	service.monitorOnce.Do(func() {
		monitorContext, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		service.monitorLifecycleMu.Lock()
		service.monitorCancel = cancel
		service.monitorDone = done
		service.monitorLifecycleMu.Unlock()
		go func() {
			defer close(done)
			var gathering sync.WaitGroup
			gathering.Go(func() { service.gatherLocalAlerts(monitorContext) })
			gathering.Go(func() { service.gatherLocalLookups(monitorContext) })
			gathering.Go(func() { service.gatherLocalForwarders(monitorContext) })
			gathering.Go(func() { service.gatherClientIdentities(monitorContext) })
			gathering.Go(func() { service.probePeers(monitorContext) })
			gathering.Go(func() { service.maintainPQCertificates(monitorContext) })
			service.monitorPrimary(monitorContext)
			gathering.Wait()
		}()
	})
}

// Synchronize records member health and returns this node's current manifest.
// A recently demoted primary continues serving this signed convergence
// endpoint so replicas can learn a planned primary handoff without a push
// connection from the former primary.
func (service *Service) Synchronize(ctx context.Context, heartbeat Heartbeat, signature string) (SyncConfiguration, error) {
	return service.SynchronizeWithProof(ctx, heartbeat, HeartbeatProof{HMAC: signature})
}

// SynchronizeWithProof is Synchronize for a heartbeat that may also carry the
// sender's own signature; see authenticateHeartbeatLocked.
func (service *Service) SynchronizeWithProof(ctx context.Context, heartbeat Heartbeat, proof HeartbeatProof) (result SyncConfiguration, resultErr error) {
	if err := service.validateSynchronizationHeartbeat(heartbeat, proof); err != nil {
		service.noteClockRefusal(heartbeat, proof.HMAC, err)
		return SyncConfiguration{}, err
	}
	if err := service.refreshPrimaryState(ctx); err != nil && !errors.Is(err, ErrNotInitialized) {
		return SyncConfiguration{}, err
	}
	service.mu.Lock()
	mirror := service.leaseMirror
	defer func() {
		service.mu.Unlock()
		if resultErr == nil && heartbeat.Primary == nil {
			result.UpdateCommand = service.updateCommand(heartbeat.NodeID)
			if service.updates != nil {
				result.UpdateProtocol = updateProtocolVersion
			}
			if result.LeaseProtocol == leaseProtocolVersion {
				result.Leases = service.exchangeLeases(ctx, mirror, heartbeat.NodeID, heartbeat.Leases)
			}
		}
	}()
	if err := service.validateSynchronizationHeartbeatLocked(heartbeat, proof); err != nil {
		return SyncConfiguration{}, err
	}
	now := service.clock()
	service.replays.record(heartbeat.NodeID, service.replayKeyLocked(heartbeat, proof), heartbeat.SentAt, now)
	service.clearClockRefusalLocked(heartbeat.NodeID)
	if heartbeat.Primary != nil {
		return service.answerPrimaryProbeLocked(heartbeat, now)
	}
	localIsPrimary := service.manifest.PrimaryID == service.nodeID
	if localIsPrimary {
		if err := service.recordSigningKeyLocked(heartbeat, proof, now); err != nil {
			return SyncConfiguration{}, err
		}
	}
	if heartbeat.AdvertiseURL != "" && localIsPrimary {
		if err := service.recordMemberIdentityLocked(heartbeat, now); err != nil {
			return SyncConfiguration{}, err
		}
	}
	service.observeHeartbeatLocked(heartbeat, now, localIsPrimary)
	return service.syncConfigurationLocked(heartbeat.NodeID, heartbeat.StateDigest, now, localIsPrimary)
}

// recordMemberIdentityLocked publishes a new manifest generation when a
// member reports a changed name, address, trust anchor, or version.
func (service *Service) recordMemberIdentityLocked(heartbeat Heartbeat, now time.Time) error {
	name, advertiseURL, trustAnchor, version, addresses, err := validateHeartbeatIdentity(heartbeat)
	if err != nil {
		return err
	}
	for _, node := range service.manifest.Nodes {
		if node.ID != heartbeat.NodeID && node.AdvertiseURL == advertiseURL {
			return errors.New("another cluster member uses this advertised URL")
		}
	}
	memberIndex := slices.IndexFunc(service.manifest.Nodes, func(node member) bool { return node.ID == heartbeat.NodeID })
	current := service.manifest.Nodes[memberIndex]
	if current.Name == name && current.AdvertiseURL == advertiseURL && current.TrustAnchor == trustAnchor && current.Version == version && slices.Equal(current.Addresses, addresses) {
		return nil
	}
	candidate := cloneManifest(service.manifest)
	candidate.Generation++
	candidate.UpdatedAt = now
	candidate.Nodes[memberIndex].Name = name
	candidate.Nodes[memberIndex].AdvertiseURL = advertiseURL
	candidate.Nodes[memberIndex].TrustAnchor = trustAnchor
	candidate.Nodes[memberIndex].Version = version
	candidate.Nodes[memberIndex].Addresses = addresses
	if err := writeManifest(service.directory, candidate); err != nil {
		return err
	}
	service.manifest = candidate
	service.clientsMu.Lock()
	clear(service.memberClients)
	service.clientsMu.Unlock()
	return nil
}

// observeHeartbeatLocked records a member's heartbeat, along with the alerts
// and lookups it reported when this node is the primary.
func (service *Service) observeHeartbeatLocked(heartbeat Heartbeat, now time.Time, localIsPrimary bool) {
	previous, previouslyObserved := service.telemetry[heartbeat.NodeID]
	if heartbeat.Alerts != nil && localIsPrimary {
		service.recordReportedAlerts(heartbeat.NodeID, heartbeat.Alerts, now)
	}
	if heartbeat.Lookups != nil && localIsPrimary {
		service.recordReportedLookups(heartbeat.NodeID, heartbeat.Lookups, now)
	}
	if heartbeat.Forwarders != nil && localIsPrimary {
		service.recordReportedForwarders(heartbeat.NodeID, heartbeat.Forwarders, now)
	}
	observed := heartbeat
	observed.Alerts, observed.Lookups, observed.Forwarders, observed.Leases = nil, nil, nil, nil
	service.telemetry[heartbeat.NodeID] = nodeTelemetry{heartbeat: observed, received: now}
	if service.logger != nil && (!previouslyObserved || previous.heartbeat.AppliedGeneration != heartbeat.AppliedGeneration) {
		syncState := SyncBehind
		if heartbeat.AppliedGeneration == service.manifest.Generation && heartbeat.StateDigest == service.manifest.StateDigest {
			syncState = SyncCurrent
		}
		service.logger.Info("cluster replica synchronization observed",
			"node_id", heartbeat.NodeID,
			"node_name", heartbeat.Name,
			"applied_generation", heartbeat.AppliedGeneration,
			"current_generation", service.manifest.Generation,
			"sync_state", syncState,
		)
	}
}

// syncConfigurationLocked builds the configuration a member receives, with the
// state snapshot only when its state is behind.
func (service *Service) syncConfigurationLocked(nodeID, stateDigest string, now time.Time, localIsPrimary bool) (SyncConfiguration, error) {
	var stateSnapshot []byte
	if stateDigest != service.manifest.StateDigest {
		var err error
		stateSnapshot, err = readStateSnapshot(service.directory, service.manifest.StateDigest, service.sealer)
		if err != nil {
			return SyncConfiguration{}, err
		}
	}
	configuration := joinConfiguration(service.manifest, stateSnapshot)
	if localIsPrimary {
		configuration.AlertProtocol = alertProtocolVersion
		configuration.LookupProtocol = lookupProtocolVersion
		configuration.ForwarderProtocol = forwarderProtocolVersion
		if service.clientIdentities.Read != nil {
			configuration.ClientIdentities = service.identityShare.due(nodeID, now)
		}
		if service.attachedNetworks.Own != nil {
			configuration.AttachedNetworks = encodeAttachedNetworks(service.attachedNetworks.Own())
		}
		if service.leaseMirror.enabled() {
			configuration.LeaseProtocol = leaseProtocolVersion
		}
	}
	return SyncConfiguration(configuration), nil
}

func (service *Service) validateSynchronizationHeartbeat(heartbeat Heartbeat, proof HeartbeatProof) error {
	service.mu.RLock()
	defer service.mu.RUnlock()
	return service.validateSynchronizationHeartbeatLocked(heartbeat, proof)
}

// validateSynchronizationHeartbeatLocked checks the signature and membership
// before the clock, so a refusal for the clock is known to come from a member
// that is up (D107).
func (service *Service) validateSynchronizationHeartbeatLocked(heartbeat Heartbeat, proof HeartbeatProof) error {
	if service.heartbeatRevoked(heartbeat, proof.HMAC) {
		return ErrNodeRemoved
	}
	if service.manifest == nil {
		return ErrNotInitialized
	}
	if heartbeat.NodeID == service.nodeID {
		return errors.New("synchronization node must be remote")
	}
	if err := service.authenticateHeartbeatLocked(heartbeat, proof); err != nil {
		return err
	}
	if offset := heartbeat.SentAt.Sub(service.clock()); offset < -heartbeatClockSkew || offset > heartbeatClockSkew {
		return &clockWindowError{offset: offset}
	}
	if service.replays.seen(heartbeat.NodeID, service.replayKeyLocked(heartbeat, proof)) {
		return errors.New("synchronization heartbeat is stale or replayed")
	}
	return nil
}

func (service *Service) monitorPrimary(ctx context.Context) {
	ticker := time.NewTicker(syncInterval)
	defer ticker.Stop()
	for {
		service.recordSynchronizationResult(service.syncFromPrimary(ctx))
		service.advanceUpdates(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (service *Service) recordSynchronizationResult(err error) {
	if service.logger == nil {
		return
	}
	service.monitorMu.Lock()
	defer service.monitorMu.Unlock()
	if err == nil {
		if service.monitorError != "" {
			service.logger.Info("cluster synchronization recovered")
			service.monitorError = ""
		}
		return
	}
	message := err.Error()
	if message == service.monitorError {
		return
	}
	service.monitorError = message
	service.logger.Warn("cluster synchronization failed", "error", err)
}

func (service *Service) syncFromPrimary(ctx context.Context) (syncErr error) {
	defer func() {
		if syncErr != nil {
			service.mu.Lock()
			service.updatePrimaryID = ""
			service.alertPrimaryID = ""
			service.forwarderPrimaryID = ""
			service.leasePrimaryID = ""
			service.mu.Unlock()
		}
	}()
	updateStatus := service.localUpdateStatus()
	leases, leasesFor := service.leaseReportForPrimary(ctx)
	service.mu.Lock()
	service.pendingUpdate = nil
	if service.manifest == nil {
		service.mu.Unlock()
		return nil
	}
	if service.manifest.PrimaryID == service.nodeID {
		service.mu.Unlock()
		return service.refreshPrimaryState(ctx)
	}
	targetID := service.takeSyncTargetLocked()
	primaryURL := memberAdvertiseURL(service.manifest, targetID)
	primary, found := manifestMember(service.manifest, targetID)
	if service.updatePrimaryID != primary.ID {
		updateStatus = nil
	}
	heartbeat, alertRevision, lookupRevision := service.primaryHeartbeatLocked(updateStatus, primary, found)
	var forwarderRevision uint64
	if found && service.forwarderPrimaryID == primary.ID {
		heartbeat.Forwarders, forwarderRevision = service.forwarderReport.pending(primary.ID, heartbeat.SentAt)
	}
	if found && leasesFor == primary.ID {
		heartbeat.Leases = leases
	}
	statusKey := service.manifest.StatusKey
	service.mu.Unlock()
	if primaryURL == "" {
		return errors.New("cluster primary has no advertised URL")
	}
	if !found {
		return errors.New("cluster primary is not present in the member manifest")
	}
	response, err := service.sendPrimaryHeartbeat(ctx, primary, primaryURL, statusKey, heartbeat)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusGone {
		if err := service.applyMembershipRemoval(); err != nil {
			return err
		}
		return nil
	}
	if response.StatusCode != http.StatusOK {
		return service.primaryRefusal(primary.ID, response)
	}
	if heartbeat.Alerts != nil {
		// The primary kept the list once it accepted the heartbeat, whatever
		// becomes of the rest of this synchronization.
		service.alertReport.delivered(primary.ID, alertRevision, heartbeat.SentAt)
	}
	if heartbeat.Lookups != nil {
		service.lookupReport.delivered(primary.ID, lookupRevision, heartbeat.SentAt)
	}
	if heartbeat.Forwarders != nil {
		service.forwarderReport.delivered(primary.ID, forwarderRevision, heartbeat.SentAt)
	}
	var configuration SyncConfiguration
	if err := json.NewDecoder(io.LimitReader(response.Body, maximumSyncBytes)).Decode(&configuration); err != nil {
		return fmt.Errorf("decode cluster synchronization response: %w", err)
	}
	if err := validateSyncConfiguration(configuration); err != nil {
		return err
	}
	if configuration.PrimaryID == primary.ID {
		service.recordSharedIdentities(ctx, configuration.ClientIdentities)
		service.receiveAttachedNetworks(primary.Name, configuration.AttachedNetworks)
		if configuration.LeaseProtocol == leaseProtocolVersion {
			service.receiveLeases(ctx, heartbeat.Leases, configuration.Leases)
		}
	}
	return service.adoptSyncConfiguration(ctx, primary, configuration)
}

// localManifestAddresses returns the DNS addresses the manifest lists for this
// node, or none while the manifest does not (yet, or any longer) name it, so a
// heartbeat sent across a membership change cannot index past the list.
func (service *Service) localManifestAddresses() []string {
	index := slices.IndexFunc(service.manifest.Nodes, func(node member) bool { return node.ID == service.nodeID })
	if index < 0 {
		return nil
	}
	return service.manifest.Nodes[index].Addresses
}

// nextHeartbeatTime returns a timestamp for an outgoing heartbeat that never
// repeats the exact wall-clock instant of a recent one on a coarse clock, so
// back-to-back heartbeats do not collide in replayGuard while still honoring
// backward clock steps.
func (service *Service) nextHeartbeatTime() time.Time {
	return service.nextHeartbeatTimeAt(service.clock())
}

func (service *Service) nextHeartbeatTimeAt(now time.Time) time.Time {
	now = now.UTC()
	for {
		previous := service.lastHeartbeatSentNano.Load()
		candidate := now
		if previous != 0 && candidate.UnixNano() <= previous && previous-candidate.UnixNano() < int64(time.Second) {
			candidate = time.Unix(0, previous+1).UTC()
		}
		if service.lastHeartbeatSentNano.CompareAndSwap(previous, candidate.UnixNano()) {
			return candidate
		}
	}
}

// primaryHeartbeatLocked builds this replica's heartbeat for the primary,
// carrying any alerts and lookups still waiting to reach it.
func (service *Service) primaryHeartbeatLocked(updateStatus *NodeUpdateStatus, primary member, found bool) (Heartbeat, uint64, uint64) {
	heartbeat := Heartbeat{
		Update: updateStatus,
		NodeID: service.nodeID, Name: service.nodeName, AdvertiseURL: service.advertiseURL,
		TrustAnchor: string(service.localTrustAnchorPEM), Version: service.version,
		Addresses:         effectiveDNSAddresses(service.localManifestAddresses(), service.dnsListeners),
		AppliedGeneration: service.manifest.Generation,
		StateDigest:       service.manifest.StateDigest,
		UpSince:           service.startedAt, SentAt: service.nextHeartbeatTime(),
	}
	if service.snapshotUnreadable {
		// Claiming the digest would tell the primary this node has the
		// state; it has a file it can't open.
		heartbeat.StateDigest = ""
	}
	if found {
		if service.clockChallengeFor == primary.ID {
			heartbeat.ClockChallenge = service.clockChallenge
		}
		service.clockChallenge, service.clockChallengeFor = "", ""
	}
	var alertRevision, lookupRevision uint64
	if found && service.alertPrimaryID == primary.ID {
		heartbeat.Alerts, alertRevision = service.alertReport.pending(primary.ID, heartbeat.SentAt)
	}
	if found && service.lookupPrimaryID == primary.ID {
		heartbeat.Lookups, lookupRevision = service.lookupReport.pending(primary.ID, heartbeat.SentAt)
	}
	return heartbeat, alertRevision, lookupRevision
}

// sendPrimaryHeartbeat posts a signed heartbeat to the primary. The caller
// closes the response body.
func (service *Service) sendPrimaryHeartbeat(ctx context.Context, primary member, primaryURL, statusKey string, heartbeat Heartbeat) (*http.Response, error) {
	client, err := service.httpClientForMember(primary)
	if err != nil {
		return nil, err
	}
	endpoint, err := url.Parse(strings.TrimRight(primaryURL, "/") + syncPath)
	if err != nil {
		return nil, fmt.Errorf("parse cluster primary URL: %w", err)
	}
	contents, err := json.Marshal(heartbeat)
	if err != nil {
		return nil, fmt.Errorf("encode cluster synchronization heartbeat: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(contents))
	if err != nil {
		return nil, fmt.Errorf("create cluster synchronization request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	service.setHeartbeatProof(request, statusKey, heartbeat)
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("synchronize with cluster primary: %w", err)
	}
	return response, nil
}

// adoptSyncConfiguration applies the primary's state and manifest when they
// are newer than this replica's, and records which primary protocols it may use.
func (service *Service) adoptSyncConfiguration(ctx context.Context, primary member, configuration SyncConfiguration) error {
	candidate := manifestFromJoinConfiguration(JoinConfiguration(configuration))
	if candidate.ClusterID == "" || !manifestContainsNode(candidate, service.nodeID) {
		return errors.New("cluster primary returned an invalid member manifest")
	}
	service.mu.RLock()
	active := service.manifest
	if active == nil || candidate.ClusterID != active.ClusterID || manifestOlder(candidate, active) {
		service.mu.RUnlock()
		return nil
	}
	stateChanged := candidate.StateDigest != active.StateDigest
	// A snapshot startup could not open is fetched again: the heartbeat
	// sent no digest for it, so the primary sends the state.
	refetch := service.snapshotUnreadable && len(configuration.StateSnapshot) > 0
	previousGeneration := active.Generation
	service.mu.RUnlock()
	if stateChanged || refetch {
		if len(configuration.StateSnapshot) == 0 {
			return errors.New("cluster primary omitted the required state snapshot")
		}
		if err := service.applyState(ctx, candidate.StateDigest, configuration.StateSnapshot); err != nil {
			return err
		}
		service.mu.Lock()
		service.snapshotUnreadable = false
		service.mu.Unlock()
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.manifest == nil || candidate.ClusterID != service.manifest.ClusterID || manifestOlder(candidate, service.manifest) {
		return nil
	}
	manifestChanged := !reflect.DeepEqual(candidate, service.manifest)
	if manifestChanged {
		if err := writeManifest(service.directory, candidate); err != nil {
			return err
		}
		service.manifest = candidate
		if err := cleanupStateSnapshots(service.directory, candidate.StateDigest); err != nil {
			return err
		}
	}
	firstSuccessfulSync := service.lastSuccessfulSync.IsZero()
	service.lastSuccessfulSync = service.clock()
	service.primaryClockRefusedAt = time.Time{}
	service.clockChallenge, service.clockChallengeFor = "", ""
	service.acceptPrimaryProtocolsLocked(primary.ID, configuration)
	service.telemetry[candidate.PrimaryID] = nodeTelemetry{
		heartbeat: Heartbeat{
			NodeID: candidate.PrimaryID, AppliedGeneration: candidate.Generation,
			UpSince: time.Time{}, SentAt: service.clock(),
		},
		received: service.clock(),
	}
	if service.logger != nil {
		switch {
		case manifestChanged:
			service.logger.Info("cluster synchronization applied",
				"primary_id", candidate.PrimaryID,
				"from_generation", previousGeneration,
				"generation", candidate.Generation,
				"state_updated", stateChanged,
				"members", len(candidate.Nodes),
			)
		case firstSuccessfulSync:
			service.logger.Info("cluster synchronization established",
				"primary_id", candidate.PrimaryID,
				"generation", candidate.Generation,
				"members", len(candidate.Nodes),
			)
		}
	}
	return nil
}

// acceptPrimaryProtocolsLocked keeps the primary's pending update command and
// notes which update, alert, lookup, and forwarder protocols it speaks.
func (service *Service) acceptPrimaryProtocolsLocked(primaryID string, configuration SyncConfiguration) {
	service.pendingUpdate = configuration.UpdateCommand
	service.updatePrimaryID = ""
	if configuration.UpdateProtocol == updateProtocolVersion && configuration.PrimaryID == primaryID {
		service.updatePrimaryID = primaryID
	}
	service.alertPrimaryID = ""
	if configuration.AlertProtocol == alertProtocolVersion && configuration.PrimaryID == primaryID {
		service.alertPrimaryID = primaryID
	}
	service.lookupPrimaryID = ""
	if configuration.LookupProtocol == lookupProtocolVersion && configuration.PrimaryID == primaryID {
		service.lookupPrimaryID = primaryID
	}
	service.forwarderPrimaryID = ""
	if configuration.ForwarderProtocol == forwarderProtocolVersion && configuration.PrimaryID == primaryID {
		service.forwarderPrimaryID = primaryID
	}
	if service.leasePrimaryID != primaryID {
		service.leaseAcknowledged, service.leaseRecovered, service.leaseWanted = 0, 0, nil
	}
	service.leasePrimaryID = ""
	if configuration.LeaseProtocol == leaseProtocolVersion && configuration.PrimaryID == primaryID {
		service.leasePrimaryID = primaryID
	}
}

func validateHeartbeatIdentity(heartbeat Heartbeat) (string, string, string, string, []string, error) {
	name := strings.TrimSpace(heartbeat.Name)
	advertiseURL := strings.TrimRight(strings.TrimSpace(heartbeat.AdvertiseURL), "/")
	trustAnchor := strings.TrimSpace(heartbeat.TrustAnchor)
	version := strings.TrimSpace(heartbeat.Version)
	if name == "" || len(name) > 128 {
		return "", "", "", "", nil, errors.New("cluster member name must contain 1 to 128 characters")
	}
	if _, err := validatePrimaryURL(advertiseURL); err != nil {
		return "", "", "", "", nil, fmt.Errorf("cluster member advertise URL: %w", err)
	}
	if trustAnchor != "" {
		if len(trustAnchor) > maximumTrustAnchorBytes {
			return "", "", "", "", nil, errors.New("cluster member trust anchor is too large")
		}
		if err := validateClusterTrustAnchor([]byte(trustAnchor)); err != nil {
			return "", "", "", "", nil, fmt.Errorf("cluster member trust anchor: %w", err)
		}
	}
	addresses, err := normalizeAddresses(heartbeat.Addresses)
	if err != nil || len(addresses) == 0 {
		return "", "", "", "", nil, errors.New("cluster member must advertise at least one valid DNS service address")
	}
	return name, advertiseURL, trustAnchor, version, addresses, nil
}

func (service *Service) applyRemoteTelemetry(state *State, now time.Time) {
	for index := range state.Nodes {
		node := &state.Nodes[index]
		if node.ID == service.nodeID {
			continue
		}
		observed, heard := service.telemetry[node.ID]
		fresh := heard && now.Sub(observed.received) <= heartbeatFreshness
		if heard {
			node.LastContact = observed.received
		}
		if fresh {
			node.UpSince = observed.heartbeat.UpSince
			node.AppliedGeneration = observed.heartbeat.AppliedGeneration
			if state.Generation >= node.AppliedGeneration {
				node.Lag = state.Generation - node.AppliedGeneration
			}
		}
		node.State, node.SyncState = classifyNode(false, node.Role, heard, fresh, node.Lag)
		if node.State == StateOnline {
			state.Connected++
		}
		if node.SyncState == SyncCurrent {
			node.LastSync = observed.received
			state.Synchronized++
		}
	}
}

func heartbeatSignature(key string, heartbeat Heartbeat) string {
	contents, _ := json.Marshal(heartbeat)
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(contents)
	return hex.EncodeToString(mac.Sum(nil))
}

func validHeartbeatSignature(key string, heartbeat Heartbeat, signature string) bool {
	provided, err := hex.DecodeString(strings.TrimSpace(signature))
	if err != nil {
		return false
	}
	expected, _ := hex.DecodeString(heartbeatSignature(key, heartbeat))
	return hmac.Equal(provided, expected)
}

func newStatusKey() (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(secret), nil
}

func memberAdvertiseURL(value *manifest, nodeID string) string {
	for _, node := range value.Nodes {
		if node.ID == nodeID {
			return node.AdvertiseURL
		}
	}
	return ""
}

func manifestMember(value *manifest, nodeID string) (member, bool) {
	for _, node := range value.Nodes {
		if node.ID == nodeID {
			return node, true
		}
	}
	return member{}, false
}

func validateSyncConfiguration(configuration SyncConfiguration) error {
	if configuration.FormatVersion != manifestVersion || !validID(configuration.ClusterID) || !validID(configuration.PrimaryID) || configuration.Generation == 0 || configuration.StatusKey == "" || (configuration.StateDigest != "" && !validStateDigest(configuration.StateDigest)) {
		return fmt.Errorf("invalid cluster synchronization response")
	}
	if len(configuration.StateSnapshot) > 0 && stateDigest(configuration.StateSnapshot) != configuration.StateDigest {
		return fmt.Errorf("invalid cluster state snapshot")
	}
	if err := validateMemberTrust(configuration.Members); err != nil {
		return fmt.Errorf("invalid cluster member trust: %w", err)
	}
	return nil
}
