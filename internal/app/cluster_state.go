package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/drudge/sable/internal/alerts"
	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/dnsprovider"
	"github.com/drudge/sable/internal/opnsense"
	"github.com/drudge/sable/internal/store"
	"github.com/drudge/sable/internal/tsig"
	"github.com/drudge/sable/internal/unifi"
	"github.com/drudge/sable/internal/webpush"
	"github.com/drudge/sable/internal/zone"
	"github.com/pelletier/go-toml/v2"
)

const clusterStateFormatVersion = 2

type authorizationStateStore interface {
	ExportAuthorizationState(context.Context) (store.AuthorizationState, error)
	ReplaceAuthorizationState(context.Context, store.AuthorizationState) error
}

// unifiCredentialVault is the part of the UniFi credential store replication
// needs. Settings alone are not enough: a promoted replica that knows the
// controller URL but has no credentials still cannot sign in to it.
type unifiCredentialVault interface {
	Get(context.Context) (unifi.Credentials, bool)
	Replace(context.Context, unifi.Credentials) error
}

// opnsenseCredentialVault is the part of the OPNsense credential store
// replication needs.
type opnsenseCredentialVault interface {
	Get(context.Context) (opnsense.Credentials, bool)
	Replace(context.Context, opnsense.Credentials) error
}

// abuseCHKeyVault is the part of the abuse.ch Auth-Key store replication
// needs.
type abuseCHKeyVault interface {
	Get(context.Context) (string, bool)
	Put(context.Context, string) error
	Lookup(context.Context) string
}

// oidcSecretVault is the part of the single sign-on secret store replication
// needs.
type oidcSecretVault interface {
	Get(context.Context) (string, error)
	Put(context.Context, string) error
}

type dnsProviderCredentialVault interface {
	Get(context.Context, string) (dnsprovider.Credentials, bool)
	Replace(context.Context, string, dnsprovider.Credentials) error
}

// pushKeyVault is the part of the push key store replication needs. Reading
// the key must never make one, since the state is captured every second.
type pushKeyVault interface {
	Sealed(context.Context) ([]byte, error)
	Replace(context.Context, []byte) error
}

// pushSubscriptionStore keeps the browsers that turned alerts on.
type pushSubscriptionStore interface {
	PushSubscriptions(context.Context) ([]webpush.Subscription, error)
	SavePushSubscription(context.Context, webpush.Subscription) error
	DeletePushSubscription(context.Context, string) error
}

type clusterStateReplicator struct {
	configuration          *config.Manager
	zones                  *zone.Manager
	authorization          authorizationStateStore
	tsigSecrets            *tsig.Store
	unifiCredentials       unifiCredentialVault
	oidcSecret             oidcSecretVault
	abuseCHKey             abuseCHKeyVault
	opnsenseCredentials    opnsenseCredentialVault
	dnsProviderCredentials dnsProviderCredentialVault
	alertSecrets           *alerts.SecretStore
	pushKeys               pushKeyVault
	pushSubscriptions      pushSubscriptionStore
	insightData            insightDataStore
	dnssecKeys             dnssecVault
	baseDirectory          string
	prepareConfiguration   func(context.Context, config.Config, string) error
}

type clusterStateSnapshot struct {
	FormatVersion int                      `json:"format_version"`
	Configuration []byte                   `json:"configuration_toml"`
	Zones         []zone.Zone              `json:"zones"`
	Authorization store.AuthorizationState `json:"authorization"`
}

type clusterRuntimeConfiguration struct {
	PasskeysDisabled bool             `toml:"passkeys_disabled"`
	Resolver         config.Resolver  `toml:"resolver"`
	TSIGKeys         []config.TSIGKey `toml:"tsig_keys"`
	Blocking         config.Blocking  `toml:"blocking"`
	QueryLogEnabled  bool             `toml:"query_log_enabled"`
	// UniFi synchronization only runs on the writable node, but the settings
	// travel to every node so a promoted replica keeps publishing hosts instead
	// of silently freezing the records it inherited.
	UniFi config.UniFi `toml:"unifi"`
	// UniFiCredentials ride beside the settings and are banked in the receiving
	// node's vault, the same way TSIG secrets are. The snapshot each node keeps
	// on disk is sealed with its vault key (cluster.Options.Sealer), so neither
	// side keeps them in the clear.
	UniFiCredentials unifi.Credentials `toml:"unifi_credentials"`
	// OPNsense travels like UniFi, and its API key and secret ride beside it
	// the same way. Both are left out until OPNsense is set up; a primary
	// that predates them sends neither, which reads as not set up.
	OPNsense            config.OPNsense      `toml:"opnsense,omitempty"`
	OPNsenseCredentials opnsense.Credentials `toml:"opnsense_credentials,omitempty"`
	// Dynamic DNS follows the writable primary. Every configured provider
	// credential travels with the settings so a promoted replica can immediately
	// resume all publishers. The singular field accepts snapshots from the
	// original one-provider implementation.
	DynamicDNS                    config.DynamicDNS               `toml:"dynamic_dns"`
	DynamicDNSProviderCredentials []clusterDNSProviderCredentials `toml:"dynamic_dns_provider_credentials,omitempty"`
	DynamicDNSCredentials         dnsprovider.Credentials         `toml:"dynamic_dns_credentials,omitempty"`
	// OIDC travels with redirect_url cleared. Every node serves the callback at
	// the same path and fills in its own host, so the section is identical
	// cluster-wide and a node that needs a different callback keeps its own
	// override instead of having the primary's imposed on it.
	OIDC config.OIDC `toml:"oidc"`
	// OIDCClientSecret is banked in the receiving node's vault like the UniFi
	// credentials. Without it a replica shows the sign-in button and then fails
	// the token exchange.
	OIDCClientSecret string `toml:"oidc_client_secret"`
	// AbuseCHKey is banked in the receiving node's vault like the UniFi
	// credentials, because every node downloads its own block lists.
	AbuseCHKey string `toml:"abusech_key,omitempty"`
	// Alerts travel whole, so a promoted replica sends to the same places and
	// a replica can say so when the lead stops answering. A snapshot from a
	// primary that predates them has none, which leaves this node's own alerts
	// as they are.
	Alerts *clusterAlerts `toml:"alerts,omitempty"`
	// InsightFindings follow the primary too: Insights alerts come from the
	// lead, so a promoted replica must judge findings the way the old lead
	// did. A primary that predates them sends none, which leaves this node's
	// own as they are.
	InsightFindings *config.InsightFindings `toml:"insight_findings,omitempty"`
	// MCP follows the primary so the endpoint is on or off across the whole
	// cluster. A primary that predates it sends none, which leaves this
	// node's own setting as it is.
	MCP *config.MCP `toml:"mcp,omitempty"`
	// InsightsEnabled turns Insights on or off across the cluster. A primary
	// that predates the switch sends none, which leaves this node's own as it
	// is.
	InsightsEnabled *bool `toml:"insights_enabled,omitempty"`
	// DHCP scopes follow the primary. The section is left out while nothing
	// is configured, so a member that predates DHCP can still decode the
	// snapshot. Unlike MCP, a missing section means none: the primary owns
	// scopes, and one that sends none has none.
	DHCP *config.DHCP `toml:"dhcp,omitempty"`
	// Devices follow the primary, since a device's rule set decides how every
	// node blocks for it. A primary that predates them sends none, which
	// leaves this node's own as they are.
	Devices *clusterDevices `toml:"devices"`
	// InsightDataDeletedAt is when the primary last deleted what Insights had
	// collected. Every node keeps its own sightings, so a replica whose copy
	// predates it deletes its own too. It is not configuration, so it is left
	// out of the comparison that decides whether configuration changed.
	InsightDataDeletedAt *time.Time `toml:"insight_data_deleted_at,omitempty"`
	// DNSSECKeys is the key state of every signed zone, banked in the
	// receiving node's vault like the TSIG secrets. Replicas sign with it and
	// never make keys of their own, so every node publishes the DNSKEY set
	// the parent's DS names. A primary that predates it sends none, which
	// leaves this node's own keys as they are.
	DNSSECKeys []clusterDNSSECKeyState `toml:"dnssec_keys,omitempty"`
}

// insightDataStore deletes what Insights collected on this node, and says
// when that last happened.
type insightDataStore interface {
	InsightDataDeletedAt(context.Context) (time.Time, bool, error)
	DeleteInsightData(context.Context, time.Time) error
}

// clusterAlerts is the alert state that follows the primary.
// clusterDevices wraps the [[clients]] list so a primary with no devices
// still sends an empty list rather than leaving a replica's own in place.
type clusterDevices struct {
	Clients []config.Client `toml:"clients"`
}

type clusterAlerts struct {
	// Settings is the [alerts] section with every destination's URL, keys,
	// and header values filled in from the primary's vault. The receiving
	// node banks them in its own vault, the way TSIG secrets cross, so the
	// destinations it writes to sable.toml carry none.
	Settings config.Alerts `toml:"settings"`
	// PushKey is the key browser pushes are signed with, as the vault keeps
	// it, base64 encoded. Browsers bind each subscription to the key they
	// subscribed with, so every node has to sign with the same one. It is
	// empty until a browser first asks for it.
	PushKey string `toml:"push_key,omitempty"`
	// PushSubscriptions are the browsers that turned alerts on. The list is
	// always whole, so an empty one means there are none.
	PushSubscriptions []clusterPushSubscription `toml:"push_subscriptions,omitempty"`
}

// clusterPushSubscription is a browser that turned alerts on, as it crosses
// to a replica.
type clusterPushSubscription struct {
	Endpoint  string    `toml:"endpoint"`
	P256DH    string    `toml:"p256dh"`
	Auth      string    `toml:"auth"`
	Label     string    `toml:"label,omitempty"`
	CreatedBy string    `toml:"created_by,omitempty"`
	CreatedAt time.Time `toml:"created_at"`
}

type clusterDNSProviderCredentials struct {
	Provider    string                  `toml:"provider"`
	Credentials dnsprovider.Credentials `toml:"credentials"`
}

func (replicator *clusterStateReplicator) setDNSProviderCredentials(credentials dnsProviderCredentialVault) {
	replicator.dnsProviderCredentials = credentials
}

// setOPNsenseCredentials has the replicator carry the OPNsense API key and
// secret.
func (replicator *clusterStateReplicator) setOPNsenseCredentials(credentials opnsenseCredentialVault) {
	replicator.opnsenseCredentials = credentials
}

// setAbuseCHKey has the replicator carry the abuse.ch Auth-Key and complete
// keyed block-list URLs with it when it prepares a configuration.
func (replicator *clusterStateReplicator) setAbuseCHKey(key abuseCHKeyVault) {
	replicator.abuseCHKey = key
	replicator.prepareConfiguration = ensureRemoteBlockListsWithKey(key.Lookup)
}

// setAlerts has the replicator carry alert settings, destination secrets, and
// what browser pushes need. Alerts replicate only once all three are known,
// because a replica takes the snapshot's subscriptions as the whole list.
func (replicator *clusterStateReplicator) setAlerts(secrets *alerts.SecretStore, pushKeys pushKeyVault, subscriptions pushSubscriptionStore) {
	replicator.alertSecrets, replicator.pushKeys, replicator.pushSubscriptions = secrets, pushKeys, subscriptions
}

// setInsightData has the replicator carry when Insights data was last
// deleted, and delete this node's copy when the primary's deletion is newer.
func (replicator *clusterStateReplicator) setInsightData(data insightDataStore) {
	replicator.insightData = data
}

func newClusterStateReplicator(
	configuration *config.Manager,
	zones *zone.Manager,
	authorization authorizationStateStore,
	tsigSecrets *tsig.Store,
	unifiCredentials unifiCredentialVault,
	oidcSecret oidcSecretVault,
) *clusterStateReplicator {
	return &clusterStateReplicator{
		configuration: configuration, zones: zones, authorization: authorization,
		tsigSecrets: tsigSecrets, unifiCredentials: unifiCredentials, oidcSecret: oidcSecret,
		baseDirectory: configuration.BaseDirectory(), prepareConfiguration: ensureRemoteBlockLists,
	}
}

func (replicator *clusterStateReplicator) Capture(ctx context.Context) ([]byte, error) {
	active := replicator.configuration.Current().Config
	// Replicas need the shared secrets to answer signed transfers, so the
	// snapshot carries them even though neither side keeps them on disk in the
	// clear. The enrollment channel is already mutually authenticated; what
	// changed is that each node stores what it receives in its own vault.
	tsigKeys, _ := replicator.tsigSecrets.Hydrate(ctx, active.TSIGKeys)
	runtimeConfiguration := clusterRuntimeConfiguration{
		Resolver:         active.Resolver,
		TSIGKeys:         tsigKeys,
		Blocking:         active.Blocking,
		QueryLogEnabled:  active.QueryLog.Enabled,
		UniFi:            active.UniFi,
		OPNsense:         active.OPNsense,
		DynamicDNS:       active.DynamicDNS,
		OIDC:             replicatedOIDC(active.OIDC),
		PasskeysDisabled: active.Security.PasskeysDisabled,
		DHCP:             replicatedDHCP(active.DHCP),
		Devices:          &clusterDevices{Clients: slices.Clone(active.Clients)},
	}
	if replicator.dnsProviderCredentials != nil {
		for _, provider := range active.DynamicDNS.ProviderNames() {
			if credentials, found := replicator.dnsProviderCredentials.Get(ctx, provider); found {
				runtimeConfiguration.DynamicDNSProviderCredentials = append(
					runtimeConfiguration.DynamicDNSProviderCredentials,
					clusterDNSProviderCredentials{Provider: provider, Credentials: credentials},
				)
			}
		}
	}
	if replicator.unifiCredentials != nil {
		if credentials, found := replicator.unifiCredentials.Get(ctx); found {
			runtimeConfiguration.UniFiCredentials = credentials
		}
	}
	if replicator.opnsenseCredentials != nil {
		if credentials, found := replicator.opnsenseCredentials.Get(ctx); found {
			runtimeConfiguration.OPNsenseCredentials = credentials
		}
	}
	if replicator.oidcSecret != nil {
		secret, _ := replicator.oidcSecret.Get(ctx)
		runtimeConfiguration.OIDCClientSecret = secret
	}
	if replicator.abuseCHKey != nil {
		runtimeConfiguration.AbuseCHKey, _ = replicator.abuseCHKey.Get(ctx)
	}
	runtimeConfiguration.Alerts = replicator.captureAlerts(ctx, active.Alerts)
	findings := active.Insights.Findings
	runtimeConfiguration.InsightFindings = &findings
	mcp := active.MCP
	runtimeConfiguration.MCP = &mcp
	insightsEnabled := active.Insights.Enabled
	runtimeConfiguration.InsightsEnabled = &insightsEnabled
	if replicator.insightData != nil {
		deletedAt, found, err := replicator.insightData.InsightDataDeletedAt(ctx)
		if err != nil {
			return nil, fmt.Errorf("read when Insights data was deleted: %w", err)
		}
		if found {
			runtimeConfiguration.InsightDataDeletedAt = &deletedAt
		}
	}
	zones := replicator.zones.CurrentRef().Zones
	dnssecKeys, err := replicator.captureDNSSECKeys(ctx, zones)
	if err != nil {
		return nil, err
	}
	runtimeConfiguration.DNSSECKeys = dnssecKeys
	configurationContents, err := toml.Marshal(runtimeConfiguration)
	if err != nil {
		return nil, fmt.Errorf("encode replicated runtime configuration: %w", err)
	}
	authorization := store.AuthorizationState{Users: []store.AuthorizationUser{}, Roles: []store.AuthorizationRole{}, Tokens: []store.AuthorizationToken{}}
	if replicator.authorization != nil {
		authorization, err = replicator.authorization.ExportAuthorizationState(ctx)
		if err != nil {
			return nil, fmt.Errorf("export replicated authorization state: %w", err)
		}
	}
	snapshot := clusterStateSnapshot{
		FormatVersion: clusterStateFormatVersion,
		Configuration: configurationContents,
		// Capture runs every heartbeat and only reads the zones to serialize them,
		// so take them by reference rather than deep-copying every zone and record.
		Zones:         zones,
		Authorization: authorization,
	}
	contents, err := json.Marshal(snapshot)
	if err != nil {
		return nil, fmt.Errorf("encode replicated application state: %w", err)
	}
	return contents, nil
}

func (replicator *clusterStateReplicator) Apply(ctx context.Context, contents []byte) error {
	snapshot, runtimeConfiguration, err := decodeClusterState(contents)
	if err != nil {
		return err
	}
	// Secrets are banked before anything is compared so the two sides can be
	// matched on names and algorithms alone. Without this, an incoming
	// snapshot would differ from the local configuration on every heartbeat.
	secretsChanged, err := replicator.storeReplicatedTSIGSecrets(ctx, &runtimeConfiguration)
	if err != nil {
		return err
	}
	if err := replicator.storeReplicatedUniFiCredentials(ctx, &runtimeConfiguration); err != nil {
		return err
	}
	if err := replicator.storeReplicatedOPNsenseCredentials(ctx, &runtimeConfiguration); err != nil {
		return err
	}
	if err := replicator.storeReplicatedDNSProviderCredentials(ctx, &runtimeConfiguration); err != nil {
		return err
	}
	if err := replicator.storeReplicatedOIDCSecret(ctx, &runtimeConfiguration); err != nil {
		return err
	}
	if err := replicator.storeReplicatedAbuseCHKey(ctx, &runtimeConfiguration); err != nil {
		return err
	}
	if err := replicator.storeReplicatedDNSSECKeys(ctx, &runtimeConfiguration); err != nil {
		return err
	}
	retiredAlertSecrets, err := replicator.storeReplicatedAlerts(ctx, &runtimeConfiguration)
	if err != nil {
		return err
	}
	if err := replicator.deleteReplicatedInsightData(ctx, runtimeConfiguration.InsightDataDeletedAt); err != nil {
		return err
	}
	runtimeConfiguration.InsightDataDeletedAt = nil
	activeConfiguration := replicatedRuntimeConfiguration(replicator.configuration.Current().Config)
	if runtimeConfiguration.Alerts == nil {
		// The primary said nothing about alerts, so this node's are neither
		// compared nor changed.
		activeConfiguration.Alerts = nil
	}
	if runtimeConfiguration.InsightFindings == nil {
		activeConfiguration.InsightFindings = nil
	}
	if runtimeConfiguration.InsightsEnabled == nil {
		activeConfiguration.InsightsEnabled = nil
	}
	if runtimeConfiguration.Devices == nil {
		activeConfiguration.Devices = nil
	}
	if runtimeConfiguration.MCP == nil {
		activeConfiguration.MCP = nil
	}
	activeZones := replicator.zones.Current().Zones
	activeAuthorization := store.AuthorizationState{}
	authorizationChanged := false
	if replicator.authorization != nil {
		activeAuthorization, err = replicator.authorization.ExportAuthorizationState(ctx)
		if err != nil {
			return fmt.Errorf("export local authorization state: %w", err)
		}
		authorizationChanged = !reflect.DeepEqual(activeAuthorization, snapshot.Authorization)
	}

	// A rotated secret leaves the replicated configuration untouched, so it is
	// forced through the same update path to make the runtime pick it up.
	configurationChanged := secretsChanged || !replicatedConfigurationEqual(activeConfiguration, runtimeConfiguration)
	if configurationChanged {
		candidate := replicator.configuration.Current().Config
		applyReplicatedRuntimeConfiguration(&candidate, runtimeConfiguration)
		if err := replicator.prepareConfiguration(ctx, candidate, replicator.baseDirectory); err != nil {
			return fmt.Errorf("prepare replicated configuration: %w", err)
		}
		if err := replicator.updateConfiguration(ctx, runtimeConfiguration); err != nil {
			return err
		}
	}
	zonesChanged := !reflect.DeepEqual(activeZones, snapshot.Zones)
	if zonesChanged {
		if err := replicator.zones.UpdateZones(ctx, func(candidate *[]zone.Zone) error {
			*candidate = zone.Clone(snapshot.Zones)
			return nil
		}); err != nil {
			var rollbackErr error
			if configurationChanged {
				rollbackErr = replicator.updateConfiguration(ctx, activeConfiguration)
			}
			return errors.Join(fmt.Errorf("apply replicated zones: %w", err), rollbackErr)
		}
	}
	if authorizationChanged {
		if err := replicator.authorization.ReplaceAuthorizationState(ctx, snapshot.Authorization); err != nil {
			var rollbackErr error
			if zonesChanged {
				rollbackErr = replicator.zones.UpdateZones(ctx, func(candidate *[]zone.Zone) error {
					*candidate = zone.Clone(activeZones)
					return nil
				})
			}
			if configurationChanged {
				rollbackErr = errors.Join(rollbackErr, replicator.updateConfiguration(ctx, activeConfiguration))
			}
			return errors.Join(fmt.Errorf("apply replicated authorization: %w", err), rollbackErr)
		}
	}
	replicator.forgetAlertSecrets(ctx, retiredAlertSecrets)
	return nil
}

func decodeClusterState(contents []byte) (clusterStateSnapshot, clusterRuntimeConfiguration, error) {
	var snapshot clusterStateSnapshot
	if err := json.Unmarshal(contents, &snapshot); err != nil {
		return clusterStateSnapshot{}, clusterRuntimeConfiguration{}, fmt.Errorf("decode replicated application state: %w", err)
	}
	if snapshot.FormatVersion != clusterStateFormatVersion {
		return clusterStateSnapshot{}, clusterRuntimeConfiguration{}, errors.New("replicated application state format is unsupported")
	}
	var runtimeConfiguration clusterRuntimeConfiguration
	if err := toml.Unmarshal(snapshot.Configuration, &runtimeConfiguration); err != nil {
		return clusterStateSnapshot{}, clusterRuntimeConfiguration{}, fmt.Errorf("decode replicated runtime configuration: %w", err)
	}
	return snapshot, runtimeConfiguration, nil
}

// storeReplicatedTSIGSecrets writes the secrets the primary sent into this
// node's vault and strips them from the snapshot, leaving only the names and
// algorithms that belong in the replica's configuration file. It reports
// whether any secret actually changed.
func (replicator *clusterStateReplicator) storeReplicatedTSIGSecrets(
	ctx context.Context,
	runtimeConfiguration *clusterRuntimeConfiguration,
) (bool, error) {
	changed := false
	for index := range runtimeConfiguration.TSIGKeys {
		key := &runtimeConfiguration.TSIGKeys[index]
		if key.Secret == "" {
			continue
		}
		stored, found := replicator.tsigSecrets.Secret(ctx, key.Name)
		if !found || stored != key.Secret {
			if err := replicator.tsigSecrets.PutSecret(ctx, key.Name, key.Secret); err != nil {
				return changed, fmt.Errorf("store replicated TSIG secret %q: %w", key.Name, err)
			}
			changed = true
		}
		key.Secret = ""
	}
	return changed, nil
}

// replicatedConfigurationEqual compares the two sides the way they will be
// written rather than field by field. An empty list is nil on the node that
// never had one and an empty slice once it has been through TOML, which
// reflect.DeepEqual reports as a difference that never converges: the snapshot
// arrives every second, so the replica would rewrite sable.toml and reapply its
// whole runtime configuration once a second, forever.
func replicatedConfigurationEqual(left, right clusterRuntimeConfiguration) bool {
	leftContents, leftErr := toml.Marshal(left)
	rightContents, rightErr := toml.Marshal(right)
	if leftErr != nil || rightErr != nil {
		return reflect.DeepEqual(left, right)
	}
	return bytes.Equal(leftContents, rightContents)
}

// replicatedDHCP is nil while nothing is configured, so the section stays out
// of a snapshot that an older member must decode.
func replicatedDHCP(settings config.DHCP) *config.DHCP {
	if settings.IsZero() {
		return nil
	}
	return &settings
}

func replicatedRuntimeConfiguration(source config.Config) clusterRuntimeConfiguration {
	findings := source.Insights.Findings
	mcp := source.MCP
	insightsEnabled := source.Insights.Enabled
	return clusterRuntimeConfiguration{
		Resolver:         source.Resolver,
		TSIGKeys:         source.TSIGKeys,
		Blocking:         source.Blocking,
		QueryLogEnabled:  source.QueryLog.Enabled,
		UniFi:            source.UniFi,
		OPNsense:         source.OPNsense,
		DynamicDNS:       source.DynamicDNS,
		OIDC:             replicatedOIDC(source.OIDC),
		PasskeysDisabled: source.Security.PasskeysDisabled,
		Alerts:           &clusterAlerts{Settings: cloneAlertSettings(source.Alerts)},
		InsightFindings:  &findings,
		MCP:              &mcp,
		InsightsEnabled:  &insightsEnabled,
		DHCP:             replicatedDHCP(source.DHCP),
		Devices:          &clusterDevices{Clients: slices.Clone(source.Clients)},
	}
}

func (replicator *clusterStateReplicator) updateConfiguration(ctx context.Context, source clusterRuntimeConfiguration) error {
	return replicator.configuration.Update(ctx, func(candidate *config.Config) error {
		applyReplicatedRuntimeConfiguration(candidate, source)
		return nil
	})
}

func applyReplicatedRuntimeConfiguration(candidate *config.Config, source clusterRuntimeConfiguration) {
	candidate.Security.PasskeysDisabled = source.PasskeysDisabled
	candidate.Resolver = source.Resolver
	candidate.TSIGKeys = append([]config.TSIGKey(nil), source.TSIGKeys...)
	candidate.Blocking = source.Blocking
	candidate.QueryLog.Enabled = source.QueryLogEnabled
	candidate.UniFi = source.UniFi
	candidate.OPNsense = source.OPNsense
	candidate.DynamicDNS = source.DynamicDNS
	// The override stays put. It names this node, and the primary has no say in
	// what hostname a browser reaches it at.
	override := candidate.OIDC.RedirectURL
	candidate.OIDC = source.OIDC
	candidate.OIDC.RedirectURL = override
	if source.Alerts != nil {
		candidate.Alerts = cloneAlertSettings(source.Alerts.Settings)
	}
	if source.InsightFindings != nil {
		candidate.Insights.Findings = *source.InsightFindings
	}
	if source.MCP != nil {
		candidate.MCP = *source.MCP
	}
	if source.InsightsEnabled != nil {
		candidate.Insights.Enabled = *source.InsightsEnabled
	}
	candidate.DHCP = config.DHCP{}
	if source.DHCP != nil {
		candidate.DHCP = *source.DHCP
	}
	if source.Devices != nil {
		// Through TOML no devices arrive as an empty list; keep nil so an
		// unchanged snapshot leaves the configuration untouched.
		candidate.Clients = nil
		if len(source.Devices.Clients) > 0 {
			candidate.Clients = slices.Clone(source.Devices.Clients)
		}
	}
}

// deleteReplicatedInsightData deletes this node's Insights data when the
// primary deleted its own after this node last did. The primary's moment is
// kept as this node's, so the same deletion is never carried out twice.
func (replicator *clusterStateReplicator) deleteReplicatedInsightData(ctx context.Context, primaryDeletedAt *time.Time) error {
	if replicator.insightData == nil || primaryDeletedAt == nil {
		return nil
	}
	deletedAt, found, err := replicator.insightData.InsightDataDeletedAt(ctx)
	if err != nil {
		return fmt.Errorf("read when Insights data was deleted: %w", err)
	}
	if found && !deletedAt.Before(*primaryDeletedAt) {
		return nil
	}
	if err := replicator.insightData.DeleteInsightData(ctx, *primaryDeletedAt); err != nil {
		return fmt.Errorf("delete Insights data as the primary did: %w", err)
	}
	return nil
}

// replicatedOIDC is the section as it crosses the wire: everything except the
// callback, which each node fills in for itself.
func replicatedOIDC(settings config.OIDC) config.OIDC {
	settings.RedirectURL = ""
	settings.Scopes = append([]string(nil), settings.Scopes...)
	settings.DefaultRoles = append([]string(nil), settings.DefaultRoles...)
	settings.RoleMappings = append([]config.OIDCRoleMapping(nil), settings.RoleMappings...)
	return settings
}

// storeReplicatedOIDCSecret banks the client secret the primary sent and strips
// it from the snapshot. Like the UniFi credentials it reports no change,
// because the relying party is rebuilt whenever the stored secret differs from
// the one it was built with.
func (replicator *clusterStateReplicator) storeReplicatedOIDCSecret(
	ctx context.Context,
	runtimeConfiguration *clusterRuntimeConfiguration,
) error {
	secret := runtimeConfiguration.OIDCClientSecret
	runtimeConfiguration.OIDCClientSecret = ""
	if replicator.oidcSecret == nil || secret == "" {
		return nil
	}
	if stored, err := replicator.oidcSecret.Get(ctx); err == nil && stored == secret {
		return nil
	}
	if err := replicator.oidcSecret.Put(ctx, secret); err != nil {
		return fmt.Errorf("store replicated single sign-on client secret: %w", err)
	}
	return nil
}

// storeReplicatedUniFiCredentials banks the credentials the primary sent and
// strips them from the snapshot, leaving a section that matches what this node
// keeps in TOML. Unlike TSIG keys it reports no change, because the
// synchronizer reads the vault on every run rather than caching what it was
// configured with.
func (replicator *clusterStateReplicator) storeReplicatedUniFiCredentials(
	ctx context.Context,
	runtimeConfiguration *clusterRuntimeConfiguration,
) error {
	credentials := runtimeConfiguration.UniFiCredentials
	runtimeConfiguration.UniFiCredentials = unifi.Credentials{}
	if replicator.unifiCredentials == nil || !credentials.Configured() {
		return nil
	}
	if stored, found := replicator.unifiCredentials.Get(ctx); found && stored == credentials {
		return nil
	}
	if err := replicator.unifiCredentials.Replace(ctx, credentials); err != nil {
		return fmt.Errorf("store replicated UniFi credentials: %w", err)
	}
	return nil
}

// storeReplicatedOPNsenseCredentials banks the API key and secret the primary
// sent and strips them from the snapshot, like the UniFi credentials.
func (replicator *clusterStateReplicator) storeReplicatedOPNsenseCredentials(
	ctx context.Context,
	runtimeConfiguration *clusterRuntimeConfiguration,
) error {
	credentials := runtimeConfiguration.OPNsenseCredentials
	runtimeConfiguration.OPNsenseCredentials = opnsense.Credentials{}
	if replicator.opnsenseCredentials == nil || !credentials.Configured() {
		return nil
	}
	if stored, found := replicator.opnsenseCredentials.Get(ctx); found && stored == credentials {
		return nil
	}
	if err := replicator.opnsenseCredentials.Replace(ctx, credentials); err != nil {
		return fmt.Errorf("store replicated OPNsense credentials: %w", err)
	}
	return nil
}

// storeReplicatedAbuseCHKey banks the abuse.ch Auth-Key the primary sent and
// strips it from the snapshot. The updater reads the vault on every download,
// so a new key reports no change.
func (replicator *clusterStateReplicator) storeReplicatedAbuseCHKey(
	ctx context.Context,
	runtimeConfiguration *clusterRuntimeConfiguration,
) error {
	key := runtimeConfiguration.AbuseCHKey
	runtimeConfiguration.AbuseCHKey = ""
	if replicator.abuseCHKey == nil || key == "" {
		return nil
	}
	if stored, found := replicator.abuseCHKey.Get(ctx); found && stored == key {
		return nil
	}
	if err := replicator.abuseCHKey.Put(ctx, key); err != nil {
		return fmt.Errorf("store replicated abuse.ch Auth-Key: %w", err)
	}
	return nil
}

func (replicator *clusterStateReplicator) storeReplicatedDNSProviderCredentials(
	ctx context.Context,
	runtimeConfiguration *clusterRuntimeConfiguration,
) error {
	credentialsByProvider := runtimeConfiguration.DynamicDNSProviderCredentials
	runtimeConfiguration.DynamicDNSProviderCredentials = nil
	if legacy := runtimeConfiguration.DynamicDNSCredentials; legacy != (dnsprovider.Credentials{}) {
		providers := runtimeConfiguration.DynamicDNS.ProviderNames()
		if len(providers) == 1 {
			credentialsByProvider = append(credentialsByProvider, clusterDNSProviderCredentials{Provider: providers[0], Credentials: legacy})
		}
	}
	runtimeConfiguration.DynamicDNSCredentials = dnsprovider.Credentials{}
	if replicator.dnsProviderCredentials == nil {
		return nil
	}
	var storeErrors []error
	for _, entry := range credentialsByProvider {
		if entry.Provider == "" || entry.Credentials == (dnsprovider.Credentials{}) {
			continue
		}
		if stored, found := replicator.dnsProviderCredentials.Get(ctx, entry.Provider); found && stored == entry.Credentials {
			continue
		}
		if err := replicator.dnsProviderCredentials.Replace(ctx, entry.Provider, entry.Credentials); err != nil {
			storeErrors = append(storeErrors, fmt.Errorf("store replicated %s DNS credentials: %w", entry.Provider, err))
		}
	}
	return errors.Join(storeErrors...)
}

// captureAlerts gathers the alert state that follows the primary. It gathers
// nothing on a node not given all the stores alerts live in, and nothing when
// the browsers cannot be read, which leaves each replica's alerts as they are
// rather than telling it there are no browsers.
func (replicator *clusterStateReplicator) captureAlerts(ctx context.Context, settings config.Alerts) *clusterAlerts {
	if replicator.alertSecrets == nil || replicator.pushKeys == nil || replicator.pushSubscriptions == nil {
		return nil
	}
	subscriptions, err := replicator.pushSubscriptions.PushSubscriptions(ctx)
	if err != nil {
		return nil
	}
	captured := &clusterAlerts{Settings: cloneAlertSettings(settings)}
	captured.Settings.Destinations = replicator.alertSecrets.Hydrate(ctx, captured.Settings.Destinations)
	// A key the vault cannot read right now is left out, which leaves each
	// replica's key as it is.
	if sealed, err := replicator.pushKeys.Sealed(ctx); err == nil && len(sealed) > 0 {
		captured.PushKey = base64.StdEncoding.EncodeToString(sealed)
	}
	for _, subscription := range subscriptions {
		captured.PushSubscriptions = append(captured.PushSubscriptions, clusterPushSubscription{
			Endpoint: subscription.Endpoint, P256DH: subscription.P256DH, Auth: subscription.Auth,
			Label: subscription.Label, CreatedBy: subscription.CreatedBy, CreatedAt: subscription.CreatedAt,
		})
	}
	// The store orders browsers by when they subscribed, which can tie. The
	// snapshot must not change unless the browsers do, or every capture
	// would look like a new generation.
	slices.SortFunc(captured.PushSubscriptions, func(left, right clusterPushSubscription) int {
		return strings.Compare(left.Endpoint, right.Endpoint)
	})
	return captured
}

// storeReplicatedAlerts banks what the primary sent about alerts: destination
// secrets into this node's vault, the push key, and the browsers. It leaves
// only the settings, without their secrets, to compare with what this node
// keeps in sable.toml, and returns the destinations whose secrets to forget
// once the rest of the state is in place. Like the UniFi credentials, secrets
// count as no change to the configuration: the dispatcher reads the vault
// every round.
func (replicator *clusterStateReplicator) storeReplicatedAlerts(
	ctx context.Context,
	runtimeConfiguration *clusterRuntimeConfiguration,
) ([]string, error) {
	incoming := runtimeConfiguration.Alerts
	if incoming == nil {
		return nil, nil
	}
	pushKey, subscriptions := incoming.PushKey, incoming.PushSubscriptions
	incoming.PushKey, incoming.PushSubscriptions = "", nil
	var storeErrors []error
	kept := make(map[string]bool, len(incoming.Settings.Destinations))
	for index := range incoming.Settings.Destinations {
		destination := &incoming.Settings.Destinations[index]
		secrets := alerts.SecretsOf(*destination)
		*destination = alerts.Strip(*destination)
		kept[destination.ID] = true
		if replicator.alertSecrets == nil {
			continue
		}
		if err := replicator.bankAlertSecrets(ctx, destination.ID, secrets); err != nil {
			storeErrors = append(storeErrors, fmt.Errorf("store replicated secrets of alert destination %q: %w", destination.Label(), err))
		}
	}
	if pushKey != "" && replicator.pushKeys != nil {
		sealed, err := base64.StdEncoding.DecodeString(pushKey)
		if err == nil {
			err = replicator.pushKeys.Replace(ctx, sealed)
		}
		if err != nil {
			storeErrors = append(storeErrors, fmt.Errorf("store replicated push key: %w", err))
		}
	}
	if replicator.pushSubscriptions != nil {
		if err := replicator.replacePushSubscriptions(ctx, subscriptions); err != nil {
			storeErrors = append(storeErrors, err)
		}
	}
	var retired []string
	for _, destination := range replicator.configuration.Current().Config.Alerts.Destinations {
		if !kept[destination.ID] {
			retired = append(retired, destination.ID)
		}
	}
	return retired, errors.Join(storeErrors...)
}

// bankAlertSecrets makes this node's vault hold what the primary's holds for
// one destination. When the primary holds none, neither does this node: a
// secret left behind would send where the primary no longer does.
func (replicator *clusterStateReplicator) bankAlertSecrets(ctx context.Context, id string, secrets alerts.Secrets) error {
	stored, found := replicator.alertSecrets.Secrets(ctx, id)
	switch {
	case secrets.Empty() && !found:
		return nil
	case secrets.Empty():
		return replicator.alertSecrets.Forget(ctx, id)
	case found && sameAlertSecrets(stored, secrets):
		return nil
	default:
		return replicator.alertSecrets.Put(ctx, id, secrets)
	}
}

// replacePushSubscriptions makes this node's browsers exactly the primary's.
// Browsers can turn alerts on only at the primary, so there is nothing of this
// node's own to keep.
func (replicator *clusterStateReplicator) replacePushSubscriptions(ctx context.Context, incoming []clusterPushSubscription) error {
	current, err := replicator.pushSubscriptions.PushSubscriptions(ctx)
	if err != nil {
		return fmt.Errorf("read push subscriptions: %w", err)
	}
	wanted := make(map[string]bool, len(incoming))
	for _, subscription := range incoming {
		wanted[subscription.Endpoint] = true
	}
	held := make(map[string]webpush.Subscription, len(current))
	for _, subscription := range current {
		if wanted[subscription.Endpoint] {
			held[subscription.Endpoint] = subscription
			continue
		}
		if err := replicator.pushSubscriptions.DeletePushSubscription(ctx, subscription.Endpoint); err != nil {
			return fmt.Errorf("remove push subscription: %w", err)
		}
	}
	for _, replicated := range incoming {
		subscription := webpush.Subscription{
			Endpoint: replicated.Endpoint, P256DH: replicated.P256DH, Auth: replicated.Auth,
			Label: replicated.Label, CreatedBy: replicated.CreatedBy, CreatedAt: replicated.CreatedAt,
		}
		if subscription.Endpoint == "" {
			continue
		}
		if existing, found := held[subscription.Endpoint]; found && samePushSubscription(existing, subscription) {
			continue
		}
		if err := replicator.pushSubscriptions.SavePushSubscription(ctx, subscription); err != nil {
			return fmt.Errorf("save push subscription: %w", err)
		}
	}
	return nil
}

// forgetAlertSecrets retires the secrets of destinations the primary removed.
// It is best effort: a secret left behind names no destination, so nothing
// sends with it.
func (replicator *clusterStateReplicator) forgetAlertSecrets(ctx context.Context, ids []string) {
	if replicator.alertSecrets == nil {
		return
	}
	for _, id := range ids {
		_ = replicator.alertSecrets.Forget(ctx, id)
	}
}

// cloneAlertSettings copies the [alerts] section, so a snapshot never shares
// a slice with the running configuration.
func cloneAlertSettings(settings config.Alerts) config.Alerts {
	settings.Destinations = slices.Clone(settings.Destinations)
	for index := range settings.Destinations {
		settings.Destinations[index].Sends = slices.Clone(settings.Destinations[index].Sends)
		settings.Destinations[index].Headers = slices.Clone(settings.Destinations[index].Headers)
	}
	return settings
}

func sameAlertSecrets(left, right alerts.Secrets) bool {
	return left.URL == right.URL && left.PushoverToken == right.PushoverToken &&
		left.PushoverUser == right.PushoverUser && slices.Equal(left.Headers, right.Headers)
}

// samePushSubscription compares subscriptions to the second, since databases
// keep subscription times at different precisions.
func samePushSubscription(left, right webpush.Subscription) bool {
	return left.Endpoint == right.Endpoint && left.P256DH == right.P256DH && left.Auth == right.Auth &&
		left.Label == right.Label && left.CreatedBy == right.CreatedBy && left.CreatedAt.Unix() == right.CreatedAt.Unix()
}
