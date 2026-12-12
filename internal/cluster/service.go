package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drudge/sable/internal/dnsname"
	"github.com/drudge/sable/internal/faultinject"
)

const (
	identityFileName = "node-id"
	manifestFileName = "cluster.json"
	manifestVersion  = 1

	RolePrimary = "primary"
	RoleReplica = "replica"
)

// NodeState is whether this node can hear another. It is worked out on every
// Snapshot, never stored, and its values are part of the API.
type NodeState string

const (
	// StateUnknown is a member this node has not heard from since it started.
	StateUnknown NodeState = "unknown"
	// StateOnline is this node, or a member whose last heartbeat is fresh.
	StateOnline NodeState = "online"
	// StateUnreachable is a member whose last heartbeat has gone stale.
	StateUnreachable NodeState = "unreachable"
)

// SyncState is how far a node's applied state is known to trail the primary's.
// Like NodeState it is worked out on every Snapshot and its values are part of
// the API.
type SyncState string

const (
	// SyncUnknown is a member that is not online, so nothing is known.
	SyncUnknown SyncState = "unknown"
	// SyncUnverified is this replica before the primary confirms its state.
	SyncUnverified SyncState = "unverified"
	// SyncCurrent is the primary, or a member that has applied every
	// generation.
	SyncCurrent SyncState = "current"
	// SyncBehind is an online member with generations still to apply.
	SyncBehind SyncState = "behind"
	// SyncClock is a member that is up but whose clock is too far from this
	// node's for its heartbeats to be accepted, so it can't synchronize.
	SyncClock SyncState = "clock"
	// SyncConflict marks a node that claims the primary role in the same
	// term as this one.
	SyncConflict SyncState = "conflict"
)

// classifyNode works out a node's state from what this node knows of it. The
// local node is always online, and current only when it is the primary; a
// replica stays unverified until the primary vouches for it. A member is
// unknown until it is heard from, unreachable once its last heartbeat is
// stale, and otherwise online and current or behind by its lag.
func classifyNode(local bool, role string, heard, fresh bool, lag uint64) (NodeState, SyncState) {
	switch {
	case local && role == RolePrimary:
		return StateOnline, SyncCurrent
	case local:
		return StateOnline, SyncUnverified
	case !heard:
		return StateUnknown, SyncUnknown
	case !fresh:
		return StateUnreachable, SyncUnknown
	case lag == 0:
		return StateOnline, SyncCurrent
	default:
		return StateOnline, SyncBehind
	}
}

var (
	ErrAlreadyInitialized = errors.New("cluster is already initialized")
	ErrNotInitialized     = errors.New("cluster is not initialized")
	ErrNotPrimary         = errors.New("cluster operation must be sent to the primary node")
	ErrNodeRemoved        = errors.New("cluster membership was removed by the primary")
)

// Options contains only node-local settings. Cluster membership is stored in
// the durable manifest and synchronized from the primary.
type Options struct {
	DataDirectory        string
	NodeName             string
	AdvertiseURL         string
	HTTPSListen          string
	DNSListeners         []string
	TrustAnchorFile      string
	HTTPSCertificateFile string
	HTTPClient           *http.Client
	Logger               *slog.Logger
	Replicator           StateReplicator
	Version              string
	StartedAt            time.Time
	// Sealer encrypts the state snapshot and this node's signing key on
	// disk. Production passes the secret vault; nil keeps them in the clear,
	// which only tests do.
	Sealer Sealer
}

type LocalConfiguration struct {
	TrustRestartRequired bool
	DataDirectory        string
	NodeName             string
	AdvertiseURL         string
	HTTPSListen          string
	TrustAnchorFile      string
}

type Node struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	AdvertiseURL      string    `json:"advertise_url,omitempty"`
	Addresses         []string  `json:"addresses"`
	Role              string    `json:"role"`
	State             NodeState `json:"state"`
	Version           string    `json:"version"`
	CreatedAt         time.Time `json:"created_at"`
	UpSince           time.Time `json:"up_since"`
	LastContact       time.Time `json:"last_contact"`
	LastSync          time.Time `json:"last_sync"`
	CurrentGeneration uint64    `json:"current_generation"`
	AppliedGeneration uint64    `json:"applied_generation"`
	Lag               uint64    `json:"lag"`
	SyncState         SyncState `json:"sync_state"`
	// ClockOffsetSeconds is how far the member's clock is ahead of this
	// node's (behind when negative), set while SyncState is clock.
	ClockOffsetSeconds int64 `json:"clock_offset_seconds,omitempty"`
}

type State struct {
	Initialized bool `json:"initialized"`
	// Joining is set while this node joins a cluster and applies its
	// primary's state, before the join completes and Initialized is set.
	Joining       bool      `json:"joining,omitempty"`
	NetworkReady  bool      `json:"network_ready"`
	NodeID        string    `json:"node_id"`
	ClusterID     string    `json:"cluster_id,omitempty"`
	ClusterDomain string    `json:"cluster_domain,omitempty"`
	Generation    uint64    `json:"generation"`
	Mode          string    `json:"mode"`
	LocalRole     string    `json:"local_role,omitempty"`
	PrimaryID     string    `json:"primary_id,omitempty"`
	PrimaryURL    string    `json:"primary_url,omitempty"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
	ObservedAt    time.Time `json:"observed_at"`
	Connected     int       `json:"connected"`
	Synchronized  int       `json:"synchronized"`
	Nodes         []Node    `json:"nodes"`
	// Term counts primary changes; see manifest.Term.
	Term uint64 `json:"term"`
	// Conflict is another node that accepts changes in this primary's term.
	Conflict *PrimaryConflict `json:"conflict,omitempty"`
}

type member struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	AdvertiseURL string    `json:"advertise_url,omitempty"`
	TrustAnchor  string    `json:"trust_anchor,omitempty"`
	Addresses    []string  `json:"addresses"`
	Role         string    `json:"role"`
	Version      string    `json:"version"`
	CreatedAt    time.Time `json:"created_at"`
	// SigningKey is the member's Ed25519 public key. Once it is set, the
	// member's heartbeats and probes must carry a signature under it, and
	// the shared status key no longer proves who sent them.
	SigningKey string `json:"signing_key,omitempty"`
	// PQSigningKey is the member's ML-DSA-65 public key. Once it is set, the
	// member's heartbeats and probes must carry a signature under it as well
	// as under SigningKey. Releases before it ignore the field.
	PQSigningKey string `json:"pq_signing_key,omitempty"`
}

type manifest struct {
	FormatVersion int    `json:"format_version"`
	ClusterID     string `json:"cluster_id"`
	ClusterDomain string `json:"cluster_domain"`
	Generation    uint64 `json:"generation"`
	// Term counts primary changes. Only Promote raises it, so a primary
	// restored from an old backup carries a lower term than the one that
	// replaced it, however many changes it has made since.
	Term        uint64    `json:"term,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
	PrimaryID   string    `json:"primary_id"`
	StatusKey   string    `json:"status_key"`
	StateDigest string    `json:"state_digest,omitempty"`
	Nodes       []member  `json:"nodes"`
	// PQCertificates is set by the primary's "Upgrade to post-quantum
	// certificates" action. Each node then adds ML-DSA certificates to its
	// own generated cluster PKI. Releases before it ignore the field.
	PQCertificates bool `json:"pq_certificates,omitempty"`
	// RetiredStatusKeys are status keys replaced when a member was removed.
	// They tell a removed node it is gone (410) and, for two minutes, still
	// admit members that do not sign with their own key yet. They stay on
	// this node: no member is ever sent them.
	RetiredStatusKeys []retiredStatusKey `json:"retired_status_keys,omitempty"`
}

type retiredStatusKey struct {
	Key       string    `json:"key"`
	RetiredAt time.Time `json:"retired_at"`
}

type Service struct {
	updates                        *clusterUpdates
	pendingUpdate                  *UpdateCommand
	updatePrimaryID                string
	mu                             sync.RWMutex
	directory                      string
	nodeID                         string
	nodeName                       string
	configuredName                 string
	advertiseURL                   string
	httpsListen                    string
	dnsListeners                   []string
	configuredHTTPSCertificateFile string
	configuredTrustAnchorFile      string
	trustAnchorFile                string
	trustAnchorPEM                 []byte
	localTrustAnchorPEM            []byte
	sealer                         Sealer
	// snapshotUnreadable is set when startup could not open the state
	// snapshot, so the next publish writes it again. Guarded by mu.
	snapshotUnreadable bool
	signingKey         ed25519.PrivateKey
	signingPublic      string
	pqSigningKey       *mldsa.PrivateKey
	pqSigningPublic    string
	version            string
	startedAt          time.Time
	manifest           *manifest
	revocations        []revokedCluster
	httpClient         *http.Client
	baseHTTPClient     *http.Client
	replicator         StateReplicator
	joining            bool
	telemetry          map[string]nodeTelemetry
	// clockRefused is the last authentic heartbeat refused for its clock,
	// by member; primaryClockRefusedAt is when the primary last refused this
	// replica's for the same reason. Either keeps the node shown as up.
	clockRefused          map[string]clockRefusal
	primaryClockRefusedAt time.Time
	// clockChallenge is the primary clockChallengeFor's challenge from its
	// last refusal for the clock, for this replica's next heartbeat (D109).
	clockChallenge, clockChallengeFor string
	monitorOnce                       sync.Once
	monitorLifecycleMu                sync.Mutex
	monitorCancel                     context.CancelFunc
	monitorDone                       <-chan struct{}
	monitorMu                         sync.Mutex
	monitorError                      string
	lastSuccessfulSync                time.Time
	captureMu                         sync.Mutex
	captureFlight                     *captureFlight
	logger                            *slog.Logger
	clientsMu                         sync.Mutex
	memberClients                     map[string]*http.Client
	// localAlerts gathers this node's own alerts while it is a replica, and
	// alertReport keeps them for the heartbeat. alertPrimaryID names the
	// primary that advertised it takes them.
	localAlerts    LocalAlerts
	alertReport    alertReporter
	alertPrimaryID string
	// reportedAlerts is what each replica last said about itself, kept while
	// this node is the primary.
	reportedAlerts map[string]reportedAlerts
	// localLookups reads which client addresses asked this node something,
	// and lookupReport keeps that for the heartbeat while this node is a
	// replica. lookupPrimaryID names the primary that advertised it takes
	// them, and reportedLookups is what each replica last said, kept while
	// this node is the primary.
	localLookups    LocalLookups
	lookupReport    lookupReporter
	lookupPrimaryID string
	reportedLookups map[string]reportedLookups
	// localForwarders reads this node's forwarder stats while it is a replica,
	// and forwarderReport keeps them for the heartbeat. forwarderPrimaryID
	// names the primary that advertised it takes them, and reportedForwarders
	// is what each replica last sent, kept while this node leads.
	localForwarders    LocalForwarders
	forwarderReport    forwarderReporter
	forwarderPrimaryID string
	reportedForwarders map[string]reportedForwarders
	// clientIdentities reads and records address-to-hardware sightings.
	// identityShare is what the lead gathered to hand replicas, and
	// identityRecording keeps a replica writing one handed batch at a time.
	clientIdentities  ClientIdentities
	identityShare     identitySharer
	identityRecording identityRecorder
	// leaseMirror reads and writes this node's DHCP lease table.
	// leasePrimaryID names the primary that advertised it mirrors leases,
	// and leaseAcknowledged is how far it last said it holds this node's.
	// leaseRecovered is how far this node has taken its own leases back
	// from that primary's mirror after a wipe, and leaseWanted, when set, is
	// the number after which that primary wants its own leases back.
	leaseMirror       LeaseMirror
	leasePrimaryID    string
	leaseAcknowledged int64
	leaseRecovered    int64
	leaseWanted       *int64
	// leaseSourcesDone, while this primary takes its own leases back, names
	// the replicas that hold none past how far it has (recoverOwnLeases).
	leaseSourcesDone map[string]bool
	// attachedNetworks reads this node's IPv6 networks and takes the lead's.
	attachedNetworks AttachedNetworks
	// primaryClaims is the latest claim to lead seen from each other node,
	// in a probe it sent or a probe answer, and probeNow asks for a probe
	// round at once.
	primaryClaims map[string]primaryClaim
	probeNow      chan struct{}
	// newerPrimary is the member this replica synchronizes from next because
	// it probed with a newer term (#588).
	newerPrimary newerPrimary
	// replays refuses a heartbeat or probe that was already received.
	replays replayGuard
	// lastHeartbeatSentNano keeps back-to-back heartbeats from reusing the
	// exact same SentAt instant on a coarse wall clock.
	lastHeartbeatSentNano atomic.Int64
	// pqUpgrader adds ML-DSA certificates to this node's cluster PKI once
	// the primary turns them on, and pqUpgradeSkipped records that this
	// node's certificate is not one it can upgrade. See pq_certificates.go.
	pqUpgrader       PQCertificateUpgrader
	pqUpgradeSkipped bool
}

func Open(options Options) (*Service, error) {
	if strings.TrimSpace(options.DataDirectory) == "" {
		return nil, errors.New("cluster data directory is required")
	}
	if options.StartedAt.IsZero() {
		options.StartedAt = faultinject.Now()
	}
	if err := os.MkdirAll(options.DataDirectory, 0o700); err != nil {
		return nil, fmt.Errorf("create cluster data directory: %w", err)
	}
	nodeID, err := loadOrCreateIdentity(options.DataDirectory)
	if err != nil {
		return nil, err
	}
	trustAnchorFile, trustAnchorPEM, err := loadPersistedClusterTrustAnchor(options.DataDirectory)
	if err != nil {
		return nil, err
	}
	localTrustAnchorPEM, err := readConfiguredTrustAnchor(options.TrustAnchorFile)
	if err != nil {
		return nil, err
	}
	if len(localTrustAnchorPEM) == 0 {
		localTrustAnchorPEM, err = readSelfSignedTrustAnchor(options.HTTPSCertificateFile)
		if err != nil {
			return nil, err
		}
	}
	baseHTTPClient, err := httpClientWithClusterTrust(options.HTTPClient, nil)
	if err != nil {
		return nil, err
	}
	baseHTTPClient = faultinject.HTTPClient(baseHTTPClient)
	signingKey, err := loadOrCreateSigningKey(options.DataDirectory, options.Sealer, options.Logger)
	if err != nil {
		return nil, err
	}
	pqSigningKey, err := derivePQSigningKey(signingKey)
	if err != nil {
		return nil, err
	}
	service := &Service{
		sealer: options.Sealer, signingKey: signingKey,
		signingPublic:   encodeSigningKey(signingKey.Public().(ed25519.PublicKey)),
		pqSigningKey:    pqSigningKey,
		pqSigningPublic: encodePQSigningKey(pqSigningKey.PublicKey()),
		directory:       options.DataDirectory, nodeID: nodeID,
		nodeName: strings.TrimSpace(options.NodeName), configuredName: strings.TrimSpace(options.NodeName),
		advertiseURL:                   strings.TrimRight(strings.TrimSpace(options.AdvertiseURL), "/"),
		httpsListen:                    strings.TrimSpace(options.HTTPSListen),
		dnsListeners:                   append([]string(nil), options.DNSListeners...),
		configuredTrustAnchorFile:      strings.TrimSpace(options.TrustAnchorFile),
		configuredHTTPSCertificateFile: strings.TrimSpace(options.HTTPSCertificateFile),
		trustAnchorFile:                trustAnchorFile, trustAnchorPEM: trustAnchorPEM,
		localTrustAnchorPEM: localTrustAnchorPEM,
		version:             options.Version, startedAt: options.StartedAt,
		telemetry: make(map[string]nodeTelemetry), httpClient: baseHTTPClient,
		baseHTTPClient: baseHTTPClient, memberClients: make(map[string]*http.Client), replicator: options.Replicator,
		logger: options.Logger, reportedAlerts: make(map[string]reportedAlerts), reportedLookups: make(map[string]reportedLookups), reportedForwarders: make(map[string]reportedForwarders),
		primaryClaims: make(map[string]primaryClaim), probeNow: make(chan struct{}, 1), replays: make(replayGuard), clockRefused: make(map[string]clockRefusal),
	}
	if service.nodeName == "" {
		service.nodeName = nodeID[:8]
	}
	service.httpClient, err = httpClientWithClusterTrust(service.httpClient, trustAnchorPEM)
	if err != nil {
		return nil, err
	}
	service.manifest, err = loadManifest(filepath.Join(options.DataDirectory, manifestFileName))
	if err != nil {
		return nil, err
	}
	service.revocations, err = loadRevocations(options.DataDirectory)
	if err != nil {
		return nil, err
	}
	if service.manifest != nil {
		// A node that rejoined a cluster it once deleted, before joins
		// forgot the record, still carries it.
		if err := service.forgetRevocationLocked(service.manifest.ClusterID); err != nil {
			return nil, err
		}
	}
	if service.manifest != nil && service.manifest.StateDigest != "" {
		if _, err := readStateSnapshot(service.directory, service.manifest.StateDigest, service.sealer); err != nil {
			// Typically a restore from a host with another vault key. The
			// snapshot is only a copy: a replica fetches the state again
			// from the primary, and a primary writes it again on its next
			// publish. Refusing to start over it left the node unusable.
			service.snapshotUnreadable = true
			if service.logger != nil {
				service.logger.Warn("cluster state snapshot cannot be opened; it is fetched or written again", "error", err)
			}
		}
	}
	return service, nil
}

func (service *Service) clock() time.Time { return faultinject.Now() }

func (service *Service) Snapshot() State {
	service.mu.RLock()
	defer service.mu.RUnlock()
	now := service.clock()
	state := State{
		NodeID: service.nodeID, NetworkReady: strings.HasPrefix(service.advertiseURL, "https://"),
		Mode: "not-configured", ObservedAt: now, Nodes: []Node{},
	}
	if service.manifest == nil {
		state.Joining = service.joining
		return state
	}
	state.Initialized = true
	state.ClusterID = service.manifest.ClusterID
	state.ClusterDomain = service.manifest.ClusterDomain
	state.Generation = service.manifest.Generation
	state.Term = service.manifest.Term
	state.Mode = "primary-replica"
	state.PrimaryID = service.manifest.PrimaryID
	state.UpdatedAt = service.manifest.UpdatedAt
	state.PrimaryURL = memberAdvertiseURL(service.manifest, service.manifest.PrimaryID)
	state.Nodes = make([]Node, 0, len(service.manifest.Nodes))
	for _, stored := range service.manifest.Nodes {
		node := Node{
			ID: stored.ID, Name: stored.Name, AdvertiseURL: stored.AdvertiseURL,
			Addresses: append([]string(nil), stored.Addresses...), Role: stored.Role,
			Version: stored.Version, CreatedAt: stored.CreatedAt, State: StateUnknown, SyncState: SyncUnknown,
			CurrentGeneration: service.manifest.Generation,
		}
		if node.ID == service.nodeID {
			node.Name = service.nodeName
			node.AdvertiseURL = service.advertiseURL
			node.Version = service.version
			node.Addresses = effectiveDNSAddresses(node.Addresses, service.dnsListeners)
			node.State, node.SyncState = classifyNode(true, node.Role, true, true, 0)
			node.UpSince = service.startedAt
			node.LastContact = now
			node.AppliedGeneration = service.manifest.Generation
			state.LocalRole = node.Role
			state.Connected++
			node.LastSync = service.lastSuccessfulSync
			if node.SyncState == SyncCurrent {
				node.LastSync = now
				state.Synchronized++
			}
		}
		state.Nodes = append(state.Nodes, node)
	}
	service.applyRemoteTelemetry(&state, now)
	service.applyClockRefusals(&state, now)
	if state.LocalRole == RoleReplica && !service.lastSuccessfulSync.IsZero() {
		primaryCurrent := slices.ContainsFunc(state.Nodes, func(node Node) bool {
			return node.ID == state.PrimaryID && node.State == StateOnline && node.SyncState == SyncCurrent
		})
		if primaryCurrent {
			for index := range state.Nodes {
				if state.Nodes[index].ID == service.nodeID {
					state.Nodes[index].SyncState = SyncCurrent
					state.Synchronized++
					break
				}
			}
		}
	}
	if conflict, found := service.primaryConflictLocked(now); found {
		applyPrimaryConflict(&state, conflict)
	}
	sortClusterNodes(state.Nodes, state.PrimaryID)
	return state
}

func sortClusterNodes(nodes []Node, primaryID string) {
	slices.SortFunc(nodes, func(left, right Node) int {
		if left.ID == primaryID && right.ID != primaryID {
			return -1
		}
		if right.ID == primaryID && left.ID != primaryID {
			return 1
		}
		if comparison := strings.Compare(strings.ToLower(left.Name), strings.ToLower(right.Name)); comparison != 0 {
			return comparison
		}
		return strings.Compare(left.ID, right.ID)
	})
}

func (service *Service) LocalConfiguration() LocalConfiguration {
	service.mu.RLock()
	configuration := LocalConfiguration{DataDirectory: service.directory, NodeName: service.configuredName, AdvertiseURL: service.advertiseURL, HTTPSListen: service.httpsListen, TrustAnchorFile: service.configuredTrustAnchorFile}
	certificateFile := service.configuredHTTPSCertificateFile
	anchor := append([]byte(nil), service.localTrustAnchorPEM...)
	service.mu.RUnlock()
	// Certificate files can be replaced in place. Inspect them on every full
	// configuration read without blocking cluster state updates on disk I/O.
	configuration.TrustRestartRequired = localTrustRestartRequired(configuration.TrustAnchorFile, certificateFile, anchor)
	return configuration
}

func (service *Service) Initialize(ctx context.Context, domain string, addresses []string) error {
	normalizedDomain, err := dnsname.Normalize(domain)
	if err != nil {
		return fmt.Errorf("cluster domain: %w", err)
	}
	normalizedAddresses, err := normalizeAddresses(addresses)
	if err != nil {
		return err
	}
	if len(normalizedAddresses) == 0 {
		return errors.New("at least one node IP address is required")
	}
	normalizedAddresses = effectiveDNSAddresses(normalizedAddresses, service.dnsListeners)
	stateContents, stateDigest, err := service.captureState(ctx)
	if err != nil {
		return err
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.manifest != nil {
		return ErrAlreadyInitialized
	}
	clusterID, err := newID()
	if err != nil {
		return fmt.Errorf("generate cluster ID: %w", err)
	}
	statusKey, err := newStatusKey()
	if err != nil {
		return fmt.Errorf("generate cluster status key: %w", err)
	}
	now := service.clock()
	candidate := &manifest{
		FormatVersion: manifestVersion, ClusterID: clusterID, ClusterDomain: normalizedDomain,
		Generation: 1, UpdatedAt: now, PrimaryID: service.nodeID, StatusKey: statusKey, StateDigest: stateDigest,
		Nodes: []member{{
			ID: service.nodeID, Name: service.nodeName, AdvertiseURL: service.advertiseURL,
			TrustAnchor: string(service.localTrustAnchorPEM),
			Addresses:   normalizedAddresses, Role: RolePrimary, Version: service.version, CreatedAt: now,
			SigningKey: service.signingPublic, PQSigningKey: service.pqSigningPublic,
		}},
	}
	if stateDigest != "" {
		if err := writeStateSnapshot(service.directory, stateDigest, stateContents, service.sealer); err != nil {
			return err
		}
	}
	if err := writeManifest(service.directory, candidate); err != nil {
		return err
	}
	service.manifest = candidate
	return nil
}

// Promote changes the writable primary and starts a new term. The current
// primary may perform a planned handoff to a replica; a replica may promote
// only itself for manual disaster recovery when the primary is unavailable.
// A primary that conflicts with another primary in its term may promote
// itself again to keep the role, which makes the other one step down.
//
// Before a recovery promotion, a replicator that implements RecoveryPreparer
// adjusts the replica's state, so the first state it publishes as primary
// already accounts for changes the failed primary may have made unseen.
func (service *Service) Promote(ctx context.Context, nodeID string) error {
	nodeID = strings.TrimSpace(nodeID)
	if service.recoveryPromotion(nodeID) {
		if preparer, ok := service.replicator.(RecoveryPreparer); ok {
			if err := preparer.PrepareRecovery(ctx); err != nil {
				return fmt.Errorf("prepare recovery promotion: %w", err)
			}
		}
	}
	return service.promote(nodeID)
}

// recoveryPromotion reports whether promoting nodeID is this replica taking
// over for its primary rather than a planned handoff or a kept primary.
func (service *Service) recoveryPromotion(nodeID string) bool {
	service.mu.RLock()
	defer service.mu.RUnlock()
	return service.manifest != nil && nodeID == service.nodeID &&
		service.manifest.PrimaryID != service.nodeID && manifestContainsNode(service.manifest, nodeID)
}

func (service *Service) promote(nodeID string) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.manifest == nil {
		return ErrNotInitialized
	}
	if !manifestContainsNode(service.manifest, nodeID) {
		return errors.New("cluster node was not found")
	}
	if service.manifest.PrimaryID == nodeID {
		if _, conflict := service.primaryConflictLocked(service.clock()); !conflict || nodeID != service.nodeID {
			return nil
		}
	}
	localIsPrimary := service.manifest.PrimaryID == service.nodeID
	if !localIsPrimary && nodeID != service.nodeID {
		return errors.New("only the current primary can promote another replica")
	}
	if localIsPrimary && nodeID != service.nodeID {
		observed, online := service.telemetry[nodeID]
		if !online || service.clock().Sub(observed.received) > heartbeatFreshness || observed.heartbeat.AppliedGeneration != service.manifest.Generation || observed.heartbeat.StateDigest != service.manifest.StateDigest {
			return errors.New("replica must be online and fully synchronized before primary handoff")
		}
	}
	candidate := cloneManifest(service.manifest)
	candidate.Generation++
	candidate.Term++
	candidate.UpdatedAt = service.clock()
	candidate.PrimaryID = nodeID
	for index := range candidate.Nodes {
		if candidate.Nodes[index].ID == nodeID {
			candidate.Nodes[index].Role = RolePrimary
		} else {
			candidate.Nodes[index].Role = RoleReplica
		}
	}
	if err := writeManifest(service.directory, candidate); err != nil {
		return err
	}
	service.manifest = candidate
	clear(service.telemetry)
	clear(service.reportedAlerts)
	clear(service.reportedLookups)
	clear(service.reportedForwarders)
	clear(service.primaryClaims)
	return nil
}

func (service *Service) Remove(_ context.Context, nodeID string) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.manifest == nil {
		return ErrNotInitialized
	}
	if service.manifest.PrimaryID != service.nodeID {
		return ErrNotPrimary
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return errors.New("cluster node ID is required")
	}
	if nodeID == service.nodeID {
		return errors.New("the primary cannot remove itself")
	}
	if !manifestContainsNode(service.manifest, nodeID) {
		return errors.New("cluster node was not found")
	}
	candidate := cloneManifest(service.manifest)
	candidate.Generation++
	candidate.UpdatedAt = service.clock()
	candidate.Nodes = slices.DeleteFunc(candidate.Nodes, func(node member) bool { return node.ID == nodeID })
	// The removed node knows the status key, so replace it. Members with a
	// signing key get the new one in their next sync response. One without
	// (a release before signing keys) can't prove itself apart from the
	// removed node any more, so it has to join again.
	statusKey, err := newStatusKey()
	if err != nil {
		return fmt.Errorf("generate cluster status key: %w", err)
	}
	candidate.RetiredStatusKeys = append(candidate.RetiredStatusKeys, retiredStatusKey{Key: candidate.StatusKey, RetiredAt: candidate.UpdatedAt})
	if len(candidate.RetiredStatusKeys) > maximumRetiredStatusKeys {
		candidate.RetiredStatusKeys = slices.Clone(candidate.RetiredStatusKeys[len(candidate.RetiredStatusKeys)-maximumRetiredStatusKeys:])
	}
	candidate.StatusKey = statusKey
	if err := writeManifest(service.directory, candidate); err != nil {
		return err
	}
	service.manifest = candidate
	for _, node := range candidate.Nodes {
		if node.SigningKey == "" && node.ID != service.nodeID && service.logger != nil {
			service.logger.Warn("cluster member has no signing key and must join the cluster again after this removal",
				"node_id", node.ID, "node_name", node.Name)
		}
	}
	delete(service.telemetry, nodeID)
	delete(service.reportedAlerts, nodeID)
	delete(service.reportedLookups, nodeID)
	delete(service.reportedForwarders, nodeID)
	service.identityShare.forget(nodeID)
	return nil
}

func (service *Service) Delete(_ context.Context) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.manifest == nil {
		return ErrNotInitialized
	}
	if service.manifest.PrimaryID != service.nodeID {
		return errors.New("only the primary can delete the cluster; replicas must leave instead")
	}
	if err := service.recordClusterRevocation(service.manifest); err != nil {
		return err
	}
	return service.clearLocalMembership()
}

// Leave removes this replica's local cluster membership without changing the
// primary's member list. The replica keeps its stable node identity and the
// last synchronized DNS state so it can continue serving independently.
func (service *Service) Leave(_ context.Context) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.manifest == nil {
		return ErrNotInitialized
	}
	if service.manifest.PrimaryID == service.nodeID {
		return errors.New("the primary cannot leave its own cluster")
	}
	if err := service.clearLocalMembership(); err != nil {
		return err
	}
	if service.logger != nil {
		service.logger.Info("local replica left cluster", "node_id", service.nodeID)
	}
	return nil
}

func (service *Service) applyMembershipRemoval() error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.manifest == nil {
		return nil
	}
	if err := service.clearLocalMembership(); err != nil {
		return err
	}
	if service.logger != nil {
		service.logger.Info("local cluster membership removed by primary", "node_id", service.nodeID)
	}
	return nil
}

// clearLocalMembership requires service.mu to be held by the caller.
func (service *Service) clearLocalMembership() error {
	if err := os.Remove(filepath.Join(service.directory, manifestFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove local cluster membership: %w", err)
	}
	if err := os.Remove(filepath.Join(service.directory, enrollmentFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove local cluster enrollment tokens: %w", err)
	}
	if err := os.Remove(filepath.Join(service.directory, persistedTrustAnchorFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove local cluster trust: %w", err)
	}
	if err := cleanupStateSnapshots(service.directory, ""); err != nil {
		return err
	}
	if err := syncDirectory(service.directory); err != nil {
		return err
	}
	service.manifest = nil
	service.trustAnchorFile = ""
	service.trustAnchorPEM = nil
	service.httpClient = service.baseHTTPClient
	service.lastSuccessfulSync = time.Time{}
	clear(service.telemetry)
	clear(service.reportedAlerts)
	clear(service.reportedLookups)
	clear(service.reportedForwarders)
	return nil
}

func (service *Service) Close(ctx context.Context) error {
	// Synchronize with a concurrent StartMonitoring call. Calling Close before
	// StartMonitoring permanently leaves monitoring disabled, which is the only
	// useful behavior for a service that is already shutting down.
	service.monitorOnce.Do(func() {})

	service.monitorLifecycleMu.Lock()
	cancel := service.monitorCancel
	done := service.monitorDone
	service.monitorLifecycleMu.Unlock()
	if cancel == nil || done == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func normalizeAddresses(addresses []string) ([]string, error) {
	result := make([]string, 0, len(addresses))
	for index, address := range addresses {
		address = strings.TrimSpace(address)
		if address == "" {
			continue
		}
		if parsed, err := netip.ParseAddr(address); err == nil && parsed.Zone() == "" {
			result = append(result, parsed.String())
			continue
		}
		if endpoint, err := netip.ParseAddrPort(address); err == nil && endpoint.Addr().Zone() == "" && endpoint.Port() != 0 {
			result = append(result, endpoint.String())
			continue
		}
		return nil, fmt.Errorf("node address %d must be an IPv4 or IPv6 address with an optional port", index+1)
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}

// effectiveDNSAddresses preserves the advertised host while filling in a
// nonstandard port from this node's actual DNS listener. Cluster addresses
// without a port continue to mean the standard DNS port 53.
func effectiveDNSAddresses(addresses, listeners []string) []string {
	result := append([]string(nil), addresses...)
	parsedListeners := make([]netip.AddrPort, 0, len(listeners))
	for _, listener := range listeners {
		if parsed, err := netip.ParseAddrPort(strings.TrimSpace(listener)); err == nil && parsed.Port() != 0 {
			parsedListeners = append(parsedListeners, parsed)
		}
	}
	for index, address := range result {
		if _, err := netip.ParseAddrPort(address); err == nil {
			continue
		}
		advertised, err := netip.ParseAddr(address)
		if err != nil {
			continue
		}
		var port uint16 = 53
		for _, listener := range parsedListeners {
			if listener.Addr() == advertised || listener.Addr().IsUnspecified() {
				port = listener.Port()
				break
			}
		}
		if port == 53 && len(parsedListeners) == 1 {
			port = parsedListeners[0].Port()
		}
		if port != 53 {
			result[index] = netip.AddrPortFrom(advertised, port).String()
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}

func loadOrCreateIdentity(directory string) (string, error) {
	path := filepath.Join(directory, identityFileName)
	contents, err := os.ReadFile(path)
	if err == nil {
		identity := strings.TrimSpace(string(contents))
		if !validID(identity) {
			return "", errors.New("cluster node identity is invalid")
		}
		return identity, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read cluster node identity: %w", err)
	}
	identity, err := newID()
	if err != nil {
		return "", fmt.Errorf("generate cluster node identity: %w", err)
	}
	if err := writeExclusiveFile(path, []byte(identity+"\n"), 0o600); err != nil {
		if errors.Is(err, os.ErrExist) {
			return loadOrCreateIdentity(directory)
		}
		return "", fmt.Errorf("persist cluster node identity: %w", err)
	}
	if err := syncDirectory(directory); err != nil {
		return "", err
	}
	return identity, nil
}

func loadManifest(path string) (*manifest, error) {
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read cluster manifest: %w", err)
	}
	var loaded manifest
	if err := json.Unmarshal(contents, &loaded); err != nil {
		return nil, fmt.Errorf("decode cluster manifest: %w", err)
	}
	if loaded.FormatVersion != manifestVersion || !validID(loaded.ClusterID) || loaded.ClusterDomain == "" || loaded.Generation == 0 || !validID(loaded.PrimaryID) || loaded.StatusKey == "" || len(loaded.Nodes) == 0 || (loaded.StateDigest != "" && !validStateDigest(loaded.StateDigest)) {
		return nil, errors.New("cluster manifest is invalid or unsupported")
	}
	for _, node := range loaded.Nodes {
		if node.TrustAnchor != "" {
			if len(node.TrustAnchor) > maximumTrustAnchorBytes {
				return nil, fmt.Errorf("cluster member %q trust anchor is too large", node.Name)
			}
			if err := validateClusterTrustAnchor([]byte(node.TrustAnchor)); err != nil {
				return nil, fmt.Errorf("cluster member %q trust anchor: %w", node.Name, err)
			}
		}
	}
	return &loaded, nil
}

func writeManifest(directory string, value *manifest) error {
	return writeClusterJSON(directory, manifestFileName, value)
}

func writeClusterJSON(directory, name string, value any) error {
	if err := faultinject.CheckWrite("write " + name); err != nil {
		return err
	}
	contents, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode cluster manifest: %w", err)
	}
	contents = append(contents, '\n')
	temporary, err := os.CreateTemp(directory, ".cluster-*.json")
	if err != nil {
		return fmt.Errorf("create temporary cluster manifest: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return fmt.Errorf("secure temporary cluster manifest: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		temporary.Close()
		return fmt.Errorf("write temporary cluster manifest: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("sync temporary cluster manifest: %w", err)
	}
	if err := temporary.Close(); err != nil {
		temporary.Close()
		return fmt.Errorf("close temporary cluster manifest: %w", err)
	}
	if err := os.Rename(temporaryPath, filepath.Join(directory, name)); err != nil {
		return fmt.Errorf("replace cluster manifest: %w", err)
	}
	return syncDirectory(directory)
}

func writeExclusiveFile(path string, contents []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(contents); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open cluster data directory for sync: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync cluster data directory: %w", err)
	}
	return nil
}

func newID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	encoded := hex.EncodeToString(value[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

func validID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	_, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil
}

func cloneManifest(source *manifest) *manifest {
	if source == nil {
		return nil
	}
	cloned := *source
	cloned.RetiredStatusKeys = slices.Clone(source.RetiredStatusKeys)
	cloned.Nodes = make([]member, len(source.Nodes))
	copy(cloned.Nodes, source.Nodes)
	for index := range cloned.Nodes {
		cloned.Nodes[index].Addresses = append([]string(nil), source.Nodes[index].Addresses...)
	}
	return &cloned
}

func manifestContainsNode(value *manifest, nodeID string) bool {
	return value != nil && slices.ContainsFunc(value.Nodes, func(node member) bool { return node.ID == nodeID })
}
