package config

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/pelletier/go-toml/v2"

	blockcompiler "github.com/drudge/sable/internal/blocking"
	"github.com/drudge/sable/internal/clientaccess"
	"github.com/drudge/sable/internal/dnsname"
	"github.com/drudge/sable/internal/dnsprovider"
	"github.com/drudge/sable/internal/durationfmt"
	"github.com/drudge/sable/internal/forwarding"
	"github.com/drudge/sable/internal/opnsense"
	"github.com/drudge/sable/internal/routers"
	"github.com/drudge/sable/internal/unifi"
)

const (
	defaultHTTPListen             = "127.0.0.1:5380"
	defaultDNSListen              = "127.0.0.1:8053"
	defaultDatabaseDriver         = "sqlite"
	defaultDatabaseDSN            = "data/sable.db"
	defaultMaxConcurrent          = 1024
	defaultMaxConcurrentPerClient = 64
	defaultResolverTimeout        = 3 * time.Second
	defaultResolverRetries        = 2
	defaultResolverRetryWait      = 1500 * time.Millisecond
	defaultShutdownTimeout        = 15 * time.Second
	defaultReloadDebounce         = 250 * time.Millisecond
	defaultCacheSize              = 65_536
	defaultCacheMinimumTTL        = 10
	defaultCacheMaximumTTL        = 7 * 24 * 60 * 60
	defaultCacheNegativeTTL       = 300
	defaultCacheFailureTTL        = 10
	defaultCacheStaleTTL          = 3 * 24 * 60 * 60
	defaultCacheStaleAnswerTTL    = 30
	defaultCacheStaleResetTTL     = 30
	defaultCacheStaleMaxWait      = 1800 * time.Millisecond
	defaultCachePrefetchMinTTL    = 2
	defaultCachePrefetchAtTTL     = 9
	defaultCachePrefetchSample    = 5 * time.Minute
	defaultCachePrefetchHits      = 30
	defaultQueryLogBuffer         = 8_192
	defaultQueryLogBatch          = 256
	defaultQueryLogFlush          = 250 * time.Millisecond
	defaultQueryLogKeep           = 30 * 24 * time.Hour
	defaultServerLogBuffer        = 4_096
	defaultServerLogBatch         = 128
	defaultServerLogFlush         = time.Second
	defaultServerLogKeep          = 60 * 24 * time.Hour
	defaultServerLogLevel         = "info"
	defaultStatisticsKeep         = durationfmt.Year
	defaultBackupDirectory        = "data/backups"
	defaultBackupInterval         = 24 * time.Hour
	defaultBackupRunAt            = "02:00"
	defaultBackupRetention        = 7
	defaultTLSVersion             = "1.3"
	defaultCertificateMode        = "manual"
	defaultACMEDirectoryURL       = "https://acme-v02.api.letsencrypt.org/directory"
	defaultACMEStorageDir         = "data/tls/acme"
	defaultACMERenewBefore        = 30 * 24 * time.Hour
	defaultHostTTL                = 300
	defaultUniFiSite              = "default"
	defaultRouterInterval         = 2 * time.Minute
	minimumRouterInterval         = 30 * time.Second
	defaultRouterRecordTTL        = 300
	defaultDynamicDNSInterval     = 5 * time.Minute
	minimumDynamicDNSInterval     = time.Minute
	defaultDynamicDNSRecordTTL    = 600
	defaultIPv4DiscoveryURL       = "https://api.ipify.org"
	defaultIPv6DiscoveryURL       = "https://api6.ipify.org"
	defaultBlockListUpdate        = 24 * time.Hour
	defaultBlockingTTL            = 30
	defaultSessionTTL             = 12 * time.Hour
	defaultAPITokenTTL            = 90 * 24 * time.Hour
	defaultSecretKeyFile          = "data/sable.key"
	defaultClusterDataDir         = "data/cluster"
	defaultZSKLifetime            = 30 * 24 * time.Hour
	defaultKSKLifetime            = 365 * 24 * time.Hour
	defaultKeyPrepublish          = 24 * time.Hour
	defaultKeyRetireAfter         = 7 * 24 * time.Hour
)

// MinimumUniFiTimeout and MaximumUniFiTimeout bound unifi.timeout. Below the
// floor a busy controller can never answer; above the ceiling a stuck one
// holds up every sync.
const (
	MinimumUniFiTimeout = 5 * time.Second
	MaximumUniFiTimeout = 10 * time.Minute
)

type Duration struct {
	time.Duration
}

func (duration *Duration) UnmarshalText(value []byte) error {
	parsed, err := durationfmt.Parse(string(value))
	if err != nil {
		return fmt.Errorf("parse duration %q: %w", value, err)
	}
	duration.Duration = parsed
	return nil
}

func (duration Duration) MarshalText() ([]byte, error) {
	return []byte(duration.String()), nil
}

func (duration Duration) String() string {
	return durationfmt.Format(duration.Duration)
}

type Config struct {
	Server       Server       `toml:"server"`
	Database     Database     `toml:"database"`
	Resolver     Resolver     `toml:"resolver"`
	TSIGKeys     []TSIGKey    `toml:"tsig_keys"`
	Blocking     Blocking     `toml:"blocking"`
	Clients      []Client     `toml:"clients"`
	Insights     Insights     `toml:"insights"`
	Alerts       Alerts       `toml:"alerts"`
	QueryLog     QueryLog     `toml:"query_log"`
	ServerLog    ServerLog    `toml:"server_log"`
	Statistics   Statistics   `toml:"statistics"`
	Backup       Backup       `toml:"backup"`
	EncryptedDNS EncryptedDNS `toml:"encrypted_dns"`
	DynamicDNS   DynamicDNS   `toml:"dynamic_dns"`
	UniFi        UniFi        `toml:"unifi"`
	OPNsense     OPNsense     `toml:"opnsense,omitempty"`
	DHCP         DHCP         `toml:"dhcp,omitempty"`
	OIDC         OIDC         `toml:"oidc"`
	MCP          MCP          `toml:"mcp"`
	Security     Security     `toml:"security"`
	Cluster      Cluster      `toml:"cluster"`
	Updates      Updates      `toml:"updates"`
	Reload       Reload       `toml:"config"`
}

// MCP controls the Model Context Protocol server through which AI
// assistants read and change DNS with an API token. It stays off until an
// operator sets it up, so no existing token gains a new use on upgrade.
// Configured records that it was set up, so pausing it keeps the card's
// Resume button instead of returning to setup.
type MCP struct {
	Configured bool `toml:"configured"`
	Enabled    bool `toml:"enabled"`
	// Tools names the tools assistants are offered. The everyday tools are
	// on by default; the ones that reach further are off until an operator
	// adds them. A token still needs each tool's grant.
	Tools []string `toml:"tools"`
	// Group names the group the setup wizard made for these tools, so the
	// wizard can show it again instead of offering to make another.
	Group string `toml:"group,omitempty"`
}

// MCPTools are the tools an operator can offer, in the order the console
// lists them.
var MCPTools = []string{
	"list_zones", "list_records", "add_record", "set_records", "update_record", "delete_record", "create_zone", "delete_zone",
	"check_domain", "allow_domain", "block_domain", "remove_domain_rule", "block_device", "unblock_device",
	"list_schedules", "override_schedule",
	"list_block_lists", "add_block_list", "remove_block_list", "refresh_block_lists",
	"lookup", "purge_cache", "list_findings", "search_queries", "search_server_logs",
	"get_version", "get_stats", "get_dynamic_dns", "sync_dynamic_dns", "get_cluster_status",
	"get_dhcp_status", "list_dhcp_leases", "set_dhcp_reservation", "remove_dhcp_reservation",
}

// DefaultMCPTools are the tools offered until an operator chooses: records,
// allow and block rules, lookups, the cache, and how the server is doing.
// Creating and deleting zones, block lists, blocking a device, overriding a schedule, updating
// Dynamic DNS, and the query and runtime logs wait to be added.
func DefaultMCPTools() []string {
	return []string{
		"list_zones", "list_records", "add_record", "set_records", "update_record", "delete_record",
		"check_domain", "allow_domain", "block_domain", "remove_domain_rule", "list_schedules", "list_block_lists",
		"lookup", "purge_cache", "list_findings",
		"get_version", "get_stats", "get_dynamic_dns", "get_cluster_status",
	}
}

func (settings MCP) validate() []error {
	var result []error
	for _, tool := range settings.Tools {
		if !slices.Contains(MCPTools, tool) {
			result = append(result, fmt.Errorf("mcp.tools: unknown tool %q", tool))
		}
	}
	return result
}

// Updates holds this node's release channel. It is not replicated to peers.
type Updates struct {
	CheckOnLogin bool `toml:"check_on_login"`
	// CheckSchedule is how often the lead looks for a release on its own while
	// CheckOnLogin is on: hourly, daily, or weekly. Daily and weekly checks run
	// at CheckAt, HH:MM in this node's local time, and weekly ones on CheckDay.
	CheckSchedule string `toml:"check_schedule"`
	CheckAt       string `toml:"check_at"`
	CheckDay      string `toml:"check_day"`
	// RestartManaged opts externally supervised deployments into rolling restarts.
	RestartManaged bool `toml:"restart_managed"`
	// PreRelease includes release candidates when resolving the newest
	// release. The console writes the operator's choice here so it survives a
	// restart, which matters because a server tracking release candidates
	// finds nothing at all on a stable-only check.
	PreRelease bool `toml:"pre_release"`
}

// TSIGKey names a shared secret used to authenticate NOTIFY, AXFR, IXFR, and
// dynamic updates. Only the name and algorithm belong in TOML: the secret
// itself lives in the encrypted vault alongside DNSSEC and ACME material, so
// the configuration file, its backups, and cluster replicas never hold it in
// the clear. Secret stays readable from TOML so an older configuration still
// loads, and the first boot after an upgrade moves it into the vault.
type TSIGKey struct {
	Name      string `toml:"name" json:"name"`
	Algorithm string `toml:"algorithm" json:"algorithm"`
	Secret    string `toml:"secret,omitempty" json:"-"`
}

type Server struct {
	HTTPListen      string   `toml:"http_listen"`
	HTTPSListen     string   `toml:"https_listen"`
	DNSListen       []string `toml:"dns_listen"`
	ShutdownTimeout Duration `toml:"shutdown_timeout"`
}

type Database struct {
	Driver string `toml:"driver"`
	DSN    string `toml:"dsn"`
}

type Resolver struct {
	MaxConcurrent          int      `toml:"max_concurrent"`
	MaxConcurrentPerClient int      `toml:"max_concurrent_per_client"`
	Recursion              string   `toml:"recursion"`
	RecursionClients       []string `toml:"recursion_clients"`
	Mode                   string   `toml:"mode"`
	Forwarders             []string `toml:"forwarders"`
	// ForwarderOrder is how each query picks among forwarders of one
	// priority: round_robin, in_order, or fastest. See forwarding.Orders.
	ForwarderOrder string   `toml:"forwarder_order"`
	RootHints      []string `toml:"root_hints"`
	// QNAMEMinimization has recursive mode ask each zone only for the next
	// label (RFC 9156), so parent zones never see the full name. It is on by
	// default; turning it off is an escape hatch for a DNS provider that
	// mishandles minimized questions.
	QNAMEMinimization          bool           `toml:"qname_minimization"`
	Routes                     []ForwardRoute `toml:"routes"`
	Hosts                      []HostOverride `toml:"hosts"`
	Timeout                    Duration       `toml:"timeout"`
	Retries                    int            `toml:"retries"`
	RetryTimeout               Duration       `toml:"retry_timeout"`
	CacheSize                  int            `toml:"cache_size"`
	CacheMinimumTTL            uint32         `toml:"cache_minimum_ttl"`
	CacheMaximumTTL            uint32         `toml:"cache_maximum_ttl"`
	CacheNegativeTTL           uint32         `toml:"cache_negative_ttl"`
	CacheFailureTTL            uint32         `toml:"cache_failure_ttl"`
	SaveCache                  bool           `toml:"save_cache"`
	ServeStale                 bool           `toml:"serve_stale"`
	CacheStaleTTL              uint32         `toml:"cache_stale_ttl"`
	CacheStaleAnswerTTL        uint32         `toml:"cache_stale_answer_ttl"`
	CacheStaleResetTTL         uint32         `toml:"cache_stale_reset_ttl"`
	CacheStaleMaxWait          Duration       `toml:"cache_stale_max_wait"`
	CachePrefetchMinimumTTL    uint32         `toml:"cache_prefetch_minimum_ttl"`
	CachePrefetchTriggerTTL    uint32         `toml:"cache_prefetch_trigger_ttl"`
	CachePrefetchSample        Duration       `toml:"cache_prefetch_sample_interval"`
	CachePrefetchHitsPerHour   uint32         `toml:"cache_prefetch_hits_per_hour"`
	DNSSECValidation           bool           `toml:"dnssec_validation"`
	DNSSECTrustAnchorUpdates   bool           `toml:"dnssec_trust_anchor_updates"`
	DNSSECTrustAnchors         []string       `toml:"dnssec_trust_anchors"`
	DNSSECNegativeTrustAnchors []string       `toml:"dnssec_negative_trust_anchors"`
}

type ForwardRoute struct {
	Domain     string   `toml:"domain"`
	Forwarders []string `toml:"forwarders"`
}

type HostOverride struct {
	Name      string   `toml:"name"`
	Addresses []string `toml:"addresses"`
	TTL       uint32   `toml:"ttl"`
}

type Blocking struct {
	Enabled         bool        `toml:"enabled"`
	Domains         []string    `toml:"domains"`
	AllowedDomains  []string    `toml:"allowed_domains"`
	Lists           []BlockList `toml:"lists"`
	UpdateInterval  Duration    `toml:"update_interval"`
	ResponseType    string      `toml:"response_type"`
	ResponseTTL     uint32      `toml:"response_ttl"`
	CustomAddresses []string    `toml:"custom_addresses"`
	// BypassClients is the old way to turn blocking off for some clients. It
	// is read once and moved into the NoBlockingRuleSetName rule set; see
	// migrateBypassClients.
	BypassClients  []string `toml:"bypass_clients,omitempty"`
	AllowTXTReport bool     `toml:"allow_txt_report"`
	// DefaultLists names the block lists for clients without a rule set. Empty
	// means every list.
	DefaultLists []string  `toml:"default_lists,omitempty"`
	RuleSets     []RuleSet `toml:"rule_sets,omitempty"`
	// Holds block everything for a device, for a while or until removed.
	Holds []Hold `toml:"holds,omitempty"`
}

type BlockList struct {
	Name   string `toml:"name"`
	Path   string `toml:"path"`
	URL    string `toml:"url"`
	Format string `toml:"format"`
}

type QueryLog struct {
	Enabled       bool     `toml:"enabled"`
	BufferSize    int      `toml:"buffer_size"`
	BatchSize     int      `toml:"batch_size"`
	FlushInterval Duration `toml:"flush_interval"`
	Retention     Duration `toml:"retention"`
}

// ServerLog controls whether the runtime log survives a restart. Without it the
// console only shows what this process logged since it started, so an upgrade
// or a crash loop erases the record of what led to it. Volume is far below the
// query log, which is why the retention default is much longer.
type ServerLog struct {
	Enabled       bool     `toml:"enabled"`
	Level         string   `toml:"level"`
	BufferSize    int      `toml:"buffer_size"`
	BatchSize     int      `toml:"batch_size"`
	FlushInterval Duration `toml:"flush_interval"`
	Retention     Duration `toml:"retention"`
}

// Statistics controls how long the minute buckets behind dashboard history
// remain available. Lifetime counters are stored separately and never fall
// when old chart buckets are pruned.
type Statistics struct {
	Retention Duration `toml:"retention"`
}

// Backup controls encrypted archives created on the node itself. The
// passphrase deliberately does not live here; it is held in the encrypted
// secret vault so sable.toml is never enough to open an archive.
type Backup struct {
	Enabled        bool     `toml:"enabled"`
	Directory      string   `toml:"directory"`
	Interval       Duration `toml:"interval"`
	RunAt          string   `toml:"run_at"`
	RetentionCount int      `toml:"retention_count"`
}

type EncryptedDNS struct {
	DoTListen       []string `toml:"dot_listen"`
	DoHListen       []string `toml:"doh_listen"`
	DoQListen       []string `toml:"doq_listen"`
	CertificateMode string   `toml:"certificate_mode"`
	CertificateFile string   `toml:"certificate_file"`
	PrivateKeyFile  string   `toml:"private_key_file"`
	MinimumVersion  string   `toml:"minimum_tls_version"`
	ACME            ACME     `toml:"acme"`
}

// ACME contains public certificate policy. Provider credentials are encrypted
// in the secret vault and are deliberately never serialized to TOML.
type ACME struct {
	Email            string   `toml:"email"`
	Domains          []string `toml:"domains"`
	DirectoryURL     string   `toml:"directory_url"`
	DNSProvider      string   `toml:"dns_provider"`
	DNSZone          string   `toml:"dns_zone"`
	StorageDirectory string   `toml:"storage_dir"`
	RenewBefore      Duration `toml:"renew_before"`
}

// DynamicDNS publishes this deployment's public addresses into an external
// authoritative DNS provider. Credentials live in the shared provider vault.
type DynamicDNS struct {
	Enabled    bool                  `toml:"enabled"`
	Interval   Duration              `toml:"interval"`
	IPv4URL    string                `toml:"ipv4_url"`
	IPv6URL    string                `toml:"ipv6_url"`
	Publishers []DynamicDNSPublisher `toml:"publishers,omitempty"`

	// Provider and Records preserve the original single-provider configuration
	// shape on input. normalizeDynamicDNS migrates them into Publishers and
	// clears them so the next settings write emits only the new shape.
	Provider string             `toml:"provider,omitempty"`
	Records  []DynamicDNSRecord `toml:"records,omitempty"`
}

// DynamicDNSPublisher is one external provider connection and every RRset it
// owns there. Credentials remain in the provider vault rather than TOML.
type DynamicDNSPublisher struct {
	Provider string             `toml:"provider"`
	Records  []DynamicDNSRecord `toml:"records"`
}

// DynamicDNSRecord is an externally hosted owner whose A and/or AAAA RRset is
// exclusively managed by Sable.
type DynamicDNSRecord struct {
	Zone string `toml:"zone"`
	Name string `toml:"name"`
	IPv4 bool   `toml:"ipv4"`
	IPv6 bool   `toml:"ipv6"`
	TTL  uint32 `toml:"ttl"`
}

func (settings DynamicDNS) Runnable() bool {
	publishers := settings.ConfiguredPublishers()
	if !settings.Enabled || len(publishers) == 0 {
		return false
	}
	for _, publisher := range publishers {
		if publisher.Provider == "" || len(publisher.Records) == 0 {
			return false
		}
	}
	return true
}

// ConfiguredPublishers returns the normalized publisher list while still
// understanding in-memory values and replicated snapshots produced by the
// original single-provider schema.
func (settings DynamicDNS) ConfiguredPublishers() []DynamicDNSPublisher {
	if len(settings.Publishers) > 0 {
		return settings.Publishers
	}
	if settings.Provider == "" && len(settings.Records) == 0 {
		return nil
	}
	return []DynamicDNSPublisher{{Provider: settings.Provider, Records: settings.Records}}
}

// ProviderNames returns the configured providers in normalized display order.
func (settings DynamicDNS) ProviderNames() []string {
	publishers := settings.ConfiguredPublishers()
	providers := make([]string, 0, len(publishers))
	for _, publisher := range publishers {
		if publisher.Provider != "" {
			providers = append(providers, publisher.Provider)
		}
	}
	return providers
}

// AllRecords flattens publisher-owned records for address discovery and status
// totals without discarding which provider owns each record.
func (settings DynamicDNS) AllRecords() []DynamicDNSRecord {
	count := 0
	for _, publisher := range settings.ConfiguredPublishers() {
		count += len(publisher.Records)
	}
	records := make([]DynamicDNSRecord, 0, count)
	for _, publisher := range settings.ConfiguredPublishers() {
		records = append(records, publisher.Records...)
	}
	return records
}

// RouterSync holds the settings every router integration shares: how often
// to read the router, what to publish, and which of its networks go into
// which zones. UniFi and OPNsense embed it, so its keys sit directly in their
// own sections.
type RouterSync struct {
	Enabled  bool            `toml:"enabled"`
	Interval Duration        `toml:"interval"`
	Sources  []string        `toml:"sources"`
	CAFile   string          `toml:"tls_ca_file"`
	Insecure bool            `toml:"tls_insecure"`
	Networks []RouterNetwork `toml:"networks"`

	// FindDevices reads the router's clients for Insights even when no
	// network is mapped to a zone, so Sable can tell which devices never ask
	// it anything without publishing their names.
	FindDevices bool `toml:"find_devices"`

	// Timeout limits each request to the router. Zero means the router's
	// own default, and the key is left out of the file then, so a node that
	// predates it can still read a replicated configuration.
	Timeout Duration `toml:"timeout,omitempty"`
}

// UniFi configures the host synchronizer that publishes UniFi networks,
// reservations, and connected clients as authoritative records. Controller
// credentials are encrypted in the secret vault and are deliberately never
// serialized to TOML.
type UniFi struct {
	RouterSync
	ControllerURL string `toml:"controller_url"`
	Site          string `toml:"site"`
}

// OPNsense configures the host synchronizer that publishes an OPNsense
// firewall's DHCP leases and reservations. The API key and secret live in the
// secret vault, like the UniFi credentials. The section is left out of the
// file until it is set up, because a node that predates it rejects the key.
type OPNsense struct {
	RouterSync
	URL string `toml:"url"`
}

// RouterNetwork maps one router network onto a Sable zone. The identifier is
// the router's own network id, which survives renames; the name is cached for
// display and for the {{network}} placeholder.
type RouterNetwork struct {
	ID               string `toml:"id"`
	Name             string `toml:"name"`
	Zone             string `toml:"zone"`
	HostnameTemplate string `toml:"hostname_template"`
	TTL              uint32 `toml:"ttl"`
	Reverse          bool   `toml:"reverse"`
	Enabled          bool   `toml:"enabled"`
}

// DisplayName names the mapping in logs and console messages, falling back to
// the router's identifier when the cached name is missing.
func (network RouterNetwork) DisplayName() string {
	if network.Name != "" {
		return network.Name
	}
	return network.ID
}

// Router returns the shared settings, so code written for any router can
// reach them through UniFi and OPNsense alike.
func (settings RouterSync) Router() RouterSync { return settings }

// SyncsReservations reports whether configured fixed-IP reservations are
// published.
func (settings RouterSync) SyncsReservations() bool {
	return slices.Contains(settings.Sources, "reservations")
}

// SyncsActiveClients reports whether currently connected clients are published.
func (settings RouterSync) SyncsActiveClients() bool {
	return slices.Contains(settings.Sources, "active")
}

// ActiveNetworks returns the mappings that are switched on.
func (settings RouterSync) ActiveNetworks() []RouterNetwork {
	networks := make([]RouterNetwork, 0, len(settings.Networks))
	for _, network := range settings.Networks {
		if network.Enabled {
			networks = append(networks, network)
		}
	}
	return networks
}

// Publishes reports whether the synchronizer writes records, which it does
// once at least one network is mapped to a zone.
func (settings RouterSync) Publishes() bool { return len(settings.ActiveNetworks()) > 0 }

// active reports whether the synchronizer has anything to do once it can
// reach the router: a network to publish, or devices to find.
func (settings RouterSync) active() bool {
	return settings.Enabled && (settings.Publishes() || settings.FindDevices)
}

// Runnable reports whether the synchronizer has enough configuration to do
// anything at all.
func (unifi UniFi) Runnable() bool { return unifi.active() && unifi.ControllerURL != "" }

// RequestTimeout is how long each controller request may take.
func (settings UniFi) RequestTimeout() time.Duration {
	if settings.Timeout.Duration > 0 {
		return settings.Timeout.Duration
	}
	return unifi.DefaultRequestTimeout
}

// Runnable reports whether the synchronizer has enough configuration to do
// anything at all.
func (settings OPNsense) Runnable() bool { return settings.active() && settings.URL != "" }

// RequestTimeout is how long each firewall request may take.
func (settings OPNsense) RequestTimeout() time.Duration {
	if settings.Timeout.Duration > 0 {
		return settings.Timeout.Duration
	}
	return opnsense.DefaultRequestTimeout
}

type Security struct {
	PasskeysDisabled bool     `toml:"passkeys_disabled"`
	Enabled          bool     `toml:"enabled"`
	SecureCookies    bool     `toml:"secure_cookies"`
	SessionTTL       Duration `toml:"session_ttl"`
	APITokenTTL      Duration `toml:"api_token_ttl"`
	SecretKeyFile    string   `toml:"secret_key_file"`
}

// Cluster contains node-local identity settings. Membership and synchronized
// state are stored in the cluster data directory, not in TOML.
type Cluster struct {
	DataDirectory   string `toml:"data_dir"`
	NodeName        string `toml:"node_name"`
	AdvertiseURL    string `toml:"advertise_url"`
	TrustAnchorFile string `toml:"trust_anchor_file"`
}

type Reload struct {
	Watch    bool     `toml:"watch"`
	Debounce Duration `toml:"debounce"`
}

func Defaults() Config {
	return Config{
		Updates: Updates{
			CheckOnLogin: true, CheckSchedule: UpdateCheckHourly, CheckAt: defaultUpdateCheckAt, CheckDay: defaultUpdateCheckDay,
		},
		Server: Server{
			HTTPListen:      defaultHTTPListen,
			DNSListen:       []string{defaultDNSListen},
			ShutdownTimeout: Duration{Duration: defaultShutdownTimeout},
		},
		Database: Database{
			Driver: defaultDatabaseDriver,
			DSN:    defaultDatabaseDSN,
		},
		Resolver: Resolver{
			MaxConcurrent: defaultMaxConcurrent, MaxConcurrentPerClient: defaultMaxConcurrentPerClient,
			Recursion:                "private",
			Mode:                     "forward",
			Forwarders:               []string{"1.1.1.1:53", "9.9.9.9:53"},
			ForwarderOrder:           forwarding.OrderRoundRobin,
			Timeout:                  Duration{Duration: defaultResolverTimeout},
			Retries:                  defaultResolverRetries,
			RetryTimeout:             Duration{Duration: defaultResolverRetryWait},
			CacheSize:                defaultCacheSize,
			CacheMinimumTTL:          defaultCacheMinimumTTL,
			CacheMaximumTTL:          defaultCacheMaximumTTL,
			CacheNegativeTTL:         defaultCacheNegativeTTL,
			CacheFailureTTL:          defaultCacheFailureTTL,
			ServeStale:               true,
			CacheStaleTTL:            defaultCacheStaleTTL,
			CacheStaleAnswerTTL:      defaultCacheStaleAnswerTTL,
			CacheStaleResetTTL:       defaultCacheStaleResetTTL,
			CacheStaleMaxWait:        Duration{Duration: defaultCacheStaleMaxWait},
			CachePrefetchMinimumTTL:  defaultCachePrefetchMinTTL,
			CachePrefetchTriggerTTL:  defaultCachePrefetchAtTTL,
			CachePrefetchSample:      Duration{Duration: defaultCachePrefetchSample},
			CachePrefetchHitsPerHour: defaultCachePrefetchHits,
			DNSSECValidation:         true,
			QNAMEMinimization:        true,
			DNSSECTrustAnchorUpdates: true,
		},
		Blocking: Blocking{
			Enabled: true, UpdateInterval: Duration{Duration: defaultBlockListUpdate},
			ResponseType: "nxdomain", ResponseTTL: defaultBlockingTTL, AllowTXTReport: true,
		},
		Alerts: Alerts{
			Send: AlertSwitches{
				Insights: true, Cluster: true, Updates: true, Integrations: true,
				Backups: AlertBackupsFailures, Server: true, Watches: true,
			},
			SignIns: AlertSignIns{After: defaultAlertSignInsAfter, Within: Duration{Duration: defaultAlertSignInsWithin}},
		},
		QueryLog: QueryLog{
			Enabled:       true,
			BufferSize:    defaultQueryLogBuffer,
			BatchSize:     defaultQueryLogBatch,
			FlushInterval: Duration{Duration: defaultQueryLogFlush},
			Retention:     Duration{Duration: defaultQueryLogKeep},
		},
		ServerLog: ServerLog{
			Enabled:       true,
			Level:         defaultServerLogLevel,
			BufferSize:    defaultServerLogBuffer,
			BatchSize:     defaultServerLogBatch,
			FlushInterval: Duration{Duration: defaultServerLogFlush},
			Retention:     Duration{Duration: defaultServerLogKeep},
		},
		Statistics: Statistics{Retention: Duration{Duration: defaultStatisticsKeep}},
		Backup: Backup{
			Directory:      defaultBackupDirectory,
			Interval:       Duration{Duration: defaultBackupInterval},
			RunAt:          defaultBackupRunAt,
			RetentionCount: defaultBackupRetention,
		},
		EncryptedDNS: EncryptedDNS{
			MinimumVersion:  defaultTLSVersion,
			CertificateMode: defaultCertificateMode,
			ACME: ACME{
				DirectoryURL: defaultACMEDirectoryURL, StorageDirectory: defaultACMEStorageDir,
				RenewBefore: Duration{Duration: defaultACMERenewBefore},
			},
		},
		MCP: MCP{Tools: DefaultMCPTools()},
		DynamicDNS: DynamicDNS{
			Interval: Duration{Duration: defaultDynamicDNSInterval},
			IPv4URL:  defaultIPv4DiscoveryURL, IPv6URL: defaultIPv6DiscoveryURL,
		},
		UniFi: UniFi{
			Site:     defaultUniFiSite,
			Interval: Duration{Duration: defaultRouterInterval},
			Sources:  []string{"reservations", "active"},
		},
		OIDC: DefaultOIDC(),
		Security: Security{
			Enabled:       true,
			SessionTTL:    Duration{Duration: defaultSessionTTL},
			APITokenTTL:   Duration{Duration: defaultAPITokenTTL},
			SecretKeyFile: defaultSecretKeyFile,
		},
		Cluster: Cluster{DataDirectory: defaultClusterDataDir},
		Reload: Reload{
			Watch:    true,
			Debounce: Duration{Duration: defaultReloadDebounce},
		},
		Insights: Insights{Enabled: true, Findings: DefaultInsightFindings()},
	}
}

func Load(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open configuration: %w", err)
	}
	defer file.Close()

	loaded, err := Decode(file)
	if err != nil {
		return Config{}, fmt.Errorf("load %s: %w", path, err)
	}
	return loaded, nil
}

func Decode(reader io.Reader) (Config, error) {
	loaded := Defaults()
	decoder := toml.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&loaded); err != nil {
		return Config{}, fmt.Errorf("decode TOML: %w", err)
	}
	loaded.normalize()
	if err := loaded.Validate(); err != nil {
		return Config{}, err
	}
	return loaded, nil
}

func (configuration Config) Validate() error {
	var validationErrors []error
	validationErrors = append(validationErrors, validateClients(configuration.Clients))
	validationErrors = append(validationErrors, validateAlerts(configuration.Alerts))
	validationErrors = append(validationErrors, configuration.Server.validateAddresses()...)
	validationErrors = append(validationErrors, configuration.Resolver.validateUpstreams()...)
	validationErrors = append(validationErrors, validateTSIGKeys(configuration.TSIGKeys)...)
	validationErrors = append(validationErrors, validateRoutes(configuration.Resolver.Routes)...)
	validationErrors = append(validationErrors, validateHosts(configuration.Resolver.Hosts)...)
	if len(configuration.Server.DNSListen) == 0 {
		validationErrors = append(validationErrors, errors.New("server.dns_listen must contain at least one address"))
	}
	validationErrors = append(validationErrors, configuration.Resolver.validate()...)
	if configuration.Server.ShutdownTimeout.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("server.shutdown_timeout must be positive"))
	}
	if configuration.Reload.Debounce.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("config.debounce must be positive"))
	}
	validationErrors = append(validationErrors, configuration.Database.validate()...)
	validationErrors = append(validationErrors, configuration.QueryLog.validate()...)
	validationErrors = append(validationErrors, configuration.ServerLog.validate()...)
	if configuration.Statistics.Retention.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("statistics.retention must be positive"))
	}
	validationErrors = append(validationErrors, configuration.Backup.validate()...)
	validationErrors = append(validationErrors, configuration.Updates.validate()...)
	validationErrors = append(validationErrors, configuration.validateEncryptedDNS()...)
	validationErrors = append(validationErrors, configuration.Security.validate()...)
	if configuration.Cluster.DataDirectory == "" {
		validationErrors = append(validationErrors, errors.New("cluster.data_dir is required"))
	}
	if err := ValidateClusterAdvertiseURL(configuration.Cluster.AdvertiseURL); err != nil {
		validationErrors = append(validationErrors, err)
	}
	if configuration.Security.Enabled && !configuration.Security.SecureCookies && !isLoopbackListener(configuration.Server.HTTPListen) {
		validationErrors = append(validationErrors, errors.New("security.secure_cookies must be true when server.http_listen is not loopback"))
	}
	validationErrors = append(validationErrors, configuration.Blocking.validate()...)
	validationErrors = append(validationErrors, validateClientRuleSets(configuration.Clients, configuration.Blocking.RuleSets)...)
	validationErrors = append(validationErrors, configuration.DynamicDNS.validate()...)
	validationErrors = append(validationErrors, configuration.MCP.validate()...)
	validationErrors = append(validationErrors, configuration.UniFi.validate()...)
	validationErrors = append(validationErrors, configuration.OPNsense.validate()...)
	validationErrors = append(validationErrors, configuration.DHCP.validate()...)
	validationErrors = append(validationErrors, configuration.OIDC.validate()...)
	for _, problem := range configuration.Insights.Findings.Problems() {
		validationErrors = append(validationErrors, problem)
	}
	if configuration.OIDC.Enabled && strings.TrimSpace(configuration.OIDC.RedirectURL) == "" {
		if err := validateProviderURL("oidc.redirect_url", configuration.OIDCRedirectURL(), true); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf(
				"%w (derived from the advertised address; set oidc.redirect_url or cluster.advertise_url)", err))
		}
	}
	return errors.Join(validationErrors...)
}

func (settings Server) validateAddresses() []error {
	var validationErrors []error
	validationErrors = append(validationErrors, validateAddress("server.http_listen", settings.HTTPListen))
	if settings.HTTPSListen != "" {
		validationErrors = append(validationErrors, validateAddress("server.https_listen", settings.HTTPSListen))
	}
	for index, address := range settings.DNSListen {
		validationErrors = append(validationErrors, validateAddress(fmt.Sprintf("server.dns_listen[%d]", index), address))
	}
	return validationErrors
}

// validateUpstreams checks where the resolver sends queries and the trust
// anchors it validates their answers with.
func (settings Resolver) validateUpstreams() []error {
	var validationErrors []error
	for index, address := range settings.Forwarders {
		validationErrors = append(validationErrors, validateForwarder(fmt.Sprintf("resolver.forwarders[%d]", index), address))
	}
	for index, address := range settings.RootHints {
		validationErrors = append(validationErrors, validateRootHint(fmt.Sprintf("resolver.root_hints[%d]", index), address))
	}
	for index, anchor := range settings.DNSSECTrustAnchors {
		if _, err := parseDNSSECTrustAnchor(anchor); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("resolver.dnssec_trust_anchors[%d]: %w", index, err))
		}
	}
	for index, anchor := range settings.DNSSECNegativeTrustAnchors {
		if anchor == "." {
			continue
		}
		if _, err := dnsname.Normalize(anchor); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("resolver.dnssec_negative_trust_anchors[%d]: %w", index, err))
		}
	}
	return validationErrors
}

func validateTSIGKeys(keys []TSIGKey) []error {
	var validationErrors []error
	seen := make(map[string]struct{}, len(keys))
	for index, key := range keys {
		field := fmt.Sprintf("tsig_keys[%d]", index)
		if key.Name == "" || key.Name == "." {
			validationErrors = append(validationErrors, fmt.Errorf("%s.name is required", field))
		}
		if _, duplicate := seen[key.Name]; duplicate {
			validationErrors = append(validationErrors, fmt.Errorf("duplicate TSIG key %q", key.Name))
		}
		seen[key.Name] = struct{}{}
		if key.Algorithm != dns.HmacSHA256 && key.Algorithm != dns.HmacSHA384 && key.Algorithm != dns.HmacSHA512 {
			validationErrors = append(validationErrors, fmt.Errorf("%s.algorithm must be hmac-sha256, hmac-sha384, or hmac-sha512", field))
		}
		// A blank secret is not an error here: the key has been migrated to
		// the vault, and the runtime fails loudly if the vault cannot produce
		// it. Only a secret still written in TOML is checked.
		if key.Secret != "" {
			if err := ValidateTSIGSecret(key.Secret); err != nil {
				validationErrors = append(validationErrors, fmt.Errorf("%s.secret: %w", field, err))
			}
		}
	}
	return validationErrors
}

func validateRoutes(routes []ForwardRoute) []error {
	var validationErrors []error
	seenDomains := make(map[string]struct{}, len(routes))
	for index, route := range routes {
		field := fmt.Sprintf("resolver.routes[%d]", index)
		if route.Domain == "" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.domain is required", field))
		}
		if _, err := dnsname.Normalize(route.Domain); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("%s.domain: %w", field, err))
		}
		if len(route.Forwarders) == 0 {
			validationErrors = append(validationErrors, fmt.Errorf("%s.forwarders must contain at least one address", field))
		}
		if _, duplicate := seenDomains[route.Domain]; duplicate {
			validationErrors = append(validationErrors, fmt.Errorf("duplicate conditional forwarding domain %q", route.Domain))
		}
		seenDomains[route.Domain] = struct{}{}
		for forwarderIndex, address := range route.Forwarders {
			validationErrors = append(validationErrors, validateForwarder(
				fmt.Sprintf("%s.forwarders[%d]", field, forwarderIndex),
				address,
			))
		}
	}
	return validationErrors
}

func validateHosts(hosts []HostOverride) []error {
	var validationErrors []error
	seenNames := make(map[string]struct{}, len(hosts))
	for index, host := range hosts {
		field := fmt.Sprintf("resolver.hosts[%d]", index)
		if host.Name == "" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.name is required", field))
		}
		if _, err := dnsname.Normalize(host.Name); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("%s.name: %w", field, err))
		}
		if _, duplicate := seenNames[host.Name]; duplicate {
			validationErrors = append(validationErrors, fmt.Errorf("duplicate local host override %q", host.Name))
		}
		seenNames[host.Name] = struct{}{}
		if len(host.Addresses) == 0 {
			validationErrors = append(validationErrors, fmt.Errorf("%s.addresses must contain at least one IP address", field))
		}
		for addressIndex, address := range host.Addresses {
			parsed, err := netip.ParseAddr(address)
			if err != nil {
				validationErrors = append(validationErrors, fmt.Errorf("%s.addresses[%d] must be an IP address: %w", field, addressIndex, err))
			} else if parsed.Zone() != "" {
				validationErrors = append(validationErrors, fmt.Errorf("%s.addresses[%d] must not contain an IPv6 zone", field, addressIndex))
			}
		}
		if host.TTL == 0 {
			validationErrors = append(validationErrors, fmt.Errorf("%s.ttl must be positive", field))
		}
	}
	return validationErrors
}

// validate checks the resolver's mode, limits, timeouts and cache settings.
func (settings Resolver) validate() []error {
	var validationErrors []error
	if settings.Mode != "forward" && settings.Mode != "recursive" {
		validationErrors = append(validationErrors, errors.New("resolver.mode must be forward or recursive"))
	}
	if _, err := clientaccess.Compile(settings.Recursion, settings.RecursionClients); err != nil {
		validationErrors = append(validationErrors, fmt.Errorf("resolver: %w", err))
	}
	if !slices.Contains(forwarding.Orders, settings.ForwarderOrder) {
		validationErrors = append(validationErrors, fmt.Errorf("resolver.forwarder_order must be one of %s", strings.Join(forwarding.Orders, ", ")))
	}
	if settings.Mode == "forward" && len(settings.Forwarders) == 0 {
		validationErrors = append(validationErrors, errors.New("resolver.forwarders must contain at least one address in forward mode"))
	}
	if settings.MaxConcurrent < 1 || settings.MaxConcurrent > 65536 || settings.MaxConcurrentPerClient < 1 || settings.MaxConcurrentPerClient > settings.MaxConcurrent {
		validationErrors = append(validationErrors, errors.New("resolver.max_concurrent must be between 1 and 65536; max_concurrent_per_client must be between 1 and max_concurrent"))
	}
	if settings.Timeout.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("resolver.timeout must be positive"))
	}
	if settings.Retries < 1 || settings.Retries > 10 {
		validationErrors = append(validationErrors, errors.New("resolver.retries must be between 1 and 10"))
	}
	if settings.RetryTimeout.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("resolver.retry_timeout must be positive"))
	}
	return append(validationErrors, settings.validateCache()...)
}

func (settings Resolver) validateCache() []error {
	var validationErrors []error
	if settings.CacheSize <= 0 {
		validationErrors = append(validationErrors, errors.New("resolver.cache_size must be positive"))
	}
	if settings.CacheMaximumTTL == 0 {
		validationErrors = append(validationErrors, errors.New("resolver.cache_maximum_ttl must be positive"))
	}
	if settings.CacheMinimumTTL > settings.CacheMaximumTTL {
		validationErrors = append(validationErrors, errors.New("resolver.cache_minimum_ttl must not exceed cache_maximum_ttl"))
	}
	if settings.ServeStale && settings.CacheStaleTTL == 0 {
		validationErrors = append(validationErrors, errors.New("resolver.cache_stale_ttl must be positive when serve_stale is enabled"))
	}
	if settings.ServeStale && settings.CacheStaleAnswerTTL == 0 {
		validationErrors = append(validationErrors, errors.New("resolver.cache_stale_answer_ttl must be positive when serve_stale is enabled"))
	}
	if settings.ServeStale && settings.CacheStaleResetTTL == 0 {
		validationErrors = append(validationErrors, errors.New("resolver.cache_stale_reset_ttl must be positive when serve_stale is enabled"))
	}
	if settings.CacheStaleMaxWait.Duration < 0 {
		validationErrors = append(validationErrors, errors.New("resolver.cache_stale_max_wait must not be negative"))
	}
	if settings.CachePrefetchSample.Duration <= 0 || settings.CachePrefetchSample.Duration > 24*time.Hour {
		validationErrors = append(validationErrors, errors.New("resolver.cache_prefetch_sample_interval must be between 1ns and 24h"))
	}
	if settings.CachePrefetchTriggerTTL > 0 && settings.CachePrefetchHitsPerHour == 0 {
		validationErrors = append(validationErrors, errors.New("resolver.cache_prefetch_hits_per_hour must be positive when prefetching is enabled"))
	}
	return validationErrors
}

func (settings Database) validate() []error {
	var validationErrors []error
	if settings.Driver != "sqlite" && settings.Driver != "postgres" {
		validationErrors = append(validationErrors, fmt.Errorf("database.driver must be sqlite or postgres, got %q", settings.Driver))
	}
	if settings.DSN == "" {
		validationErrors = append(validationErrors, errors.New("database.dsn is required"))
	}
	return validationErrors
}

func (settings QueryLog) validate() []error {
	var validationErrors []error
	if settings.BufferSize <= 0 {
		validationErrors = append(validationErrors, errors.New("query_log.buffer_size must be positive"))
	}
	if settings.BatchSize <= 0 || settings.BatchSize > settings.BufferSize {
		validationErrors = append(validationErrors, errors.New("query_log.batch_size must be positive and no larger than buffer_size"))
	}
	if settings.FlushInterval.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("query_log.flush_interval must be positive"))
	}
	if settings.Retention.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("query_log.retention must be positive"))
	}
	return validationErrors
}

func (settings ServerLog) validate() []error {
	var validationErrors []error
	if settings.BufferSize <= 0 {
		validationErrors = append(validationErrors, errors.New("server_log.buffer_size must be positive"))
	}
	if settings.BatchSize <= 0 || settings.BatchSize > settings.BufferSize {
		validationErrors = append(validationErrors, errors.New("server_log.batch_size must be positive and no larger than buffer_size"))
	}
	if settings.FlushInterval.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("server_log.flush_interval must be positive"))
	}
	if settings.Retention.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("server_log.retention must be positive"))
	}
	if !validServerLogLevel(settings.Level) {
		validationErrors = append(validationErrors, fmt.Errorf("server_log.level must be debug, info, warn, or error, got %q", settings.Level))
	}
	return validationErrors
}

func (settings Backup) validate() []error {
	var validationErrors []error
	if settings.Directory == "" {
		validationErrors = append(validationErrors, errors.New("backup.directory is required"))
	}
	if settings.Interval.Duration < time.Hour {
		validationErrors = append(validationErrors, errors.New("backup.interval must be at least 1h"))
	}
	if _, err := time.Parse("15:04", settings.RunAt); err != nil {
		validationErrors = append(validationErrors, errors.New("backup.run_at must use HH:MM local time"))
	}
	if settings.RetentionCount < 1 || settings.RetentionCount > 1000 {
		validationErrors = append(validationErrors, errors.New("backup.retention_count must be between 1 and 1000"))
	}
	return validationErrors
}

// validateEncryptedDNS checks the encrypted listeners and their certificate.
// It is a Config method because listener conflicts and the HTTPS console
// listener live outside the encrypted_dns section.
func (configuration Config) validateEncryptedDNS() []error {
	var validationErrors []error
	encrypted := configuration.EncryptedDNS
	for index, address := range encrypted.DoTListen {
		validationErrors = append(validationErrors, validateAddress(fmt.Sprintf("encrypted_dns.dot_listen[%d]", index), address))
	}
	for index, address := range encrypted.DoHListen {
		validationErrors = append(validationErrors, validateAddress(fmt.Sprintf("encrypted_dns.doh_listen[%d]", index), address))
	}
	for index, address := range encrypted.DoQListen {
		validationErrors = append(validationErrors, validateAddress(fmt.Sprintf("encrypted_dns.doq_listen[%d]", index), address))
	}
	validationErrors = append(validationErrors, validateTCPListenerConflicts(configuration))
	validationErrors = append(validationErrors, validateUDPListenerConflicts(configuration))
	if encrypted.CertificateMode != "manual" && encrypted.CertificateMode != "acme" {
		validationErrors = append(validationErrors, errors.New("encrypted_dns.certificate_mode must be manual or acme"))
	}
	if (encrypted.encryptedListenerCount() > 0 || configuration.Server.HTTPSListen != "") && encrypted.CertificateMode == "manual" {
		if encrypted.CertificateFile == "" {
			validationErrors = append(validationErrors, errors.New("encrypted_dns.certificate_file is required for encrypted listeners"))
		}
		if encrypted.PrivateKeyFile == "" {
			validationErrors = append(validationErrors, errors.New("encrypted_dns.private_key_file is required for encrypted listeners"))
		}
	}
	if encrypted.CertificateMode == "acme" {
		validationErrors = append(validationErrors, encrypted.ACME.validate()...)
	}
	if encrypted.MinimumVersion != "1.2" && encrypted.MinimumVersion != "1.3" {
		validationErrors = append(validationErrors, errors.New("encrypted_dns.minimum_tls_version must be 1.2 or 1.3"))
	}
	return validationErrors
}

func (settings ACME) validate() []error {
	var validationErrors []error
	if len(settings.Domains) == 0 {
		validationErrors = append(validationErrors, errors.New("encrypted_dns.acme.domains requires at least one domain"))
	}
	for index, domain := range settings.Domains {
		name := strings.TrimPrefix(domain, "*.")
		if name == "" || name == "." {
			validationErrors = append(validationErrors, fmt.Errorf("encrypted_dns.acme.domains[%d] is invalid", index))
		} else if _, err := dnsname.Normalize(name); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("encrypted_dns.acme.domains[%d]: %w", index, err))
		}
	}
	if settings.Email == "" || !strings.Contains(settings.Email, "@") {
		validationErrors = append(validationErrors, errors.New("encrypted_dns.acme.email must be a valid contact email"))
	}
	if directory, err := url.Parse(settings.DirectoryURL); err != nil || directory.Scheme != "https" || directory.Host == "" {
		validationErrors = append(validationErrors, errors.New("encrypted_dns.acme.directory_url must be an HTTPS URL"))
	}
	if !slices.Contains([]string{"cloudflare", "porkbun", "namecheap", "godaddy", "digitalocean", "hetzner", "rfc2136", "route53", "ovh"}, settings.DNSProvider) {
		validationErrors = append(validationErrors, errors.New("encrypted_dns.acme.dns_provider is not supported"))
	}
	if settings.StorageDirectory == "" {
		validationErrors = append(validationErrors, errors.New("encrypted_dns.acme.storage_dir is required"))
	}
	if settings.RenewBefore.Duration < 24*time.Hour || settings.RenewBefore.Duration > 60*24*time.Hour {
		validationErrors = append(validationErrors, errors.New("encrypted_dns.acme.renew_before must be between 1d and 60d"))
	}
	return validationErrors
}

func (settings Security) validate() []error {
	var validationErrors []error
	if settings.SessionTTL.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("security.session_ttl must be positive"))
	}
	if settings.APITokenTTL.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("security.api_token_ttl must be positive"))
	}
	if settings.SecretKeyFile == "" {
		validationErrors = append(validationErrors, errors.New("security.secret_key_file is required"))
	}
	return validationErrors
}

func (settings Blocking) validate() []error {
	var validationErrors []error
	validationErrors = append(validationErrors, validatePolicyDomains("blocking.domains", settings.Domains)...)
	seenLists := make(map[string]struct{}, len(settings.Lists))
	for index, list := range settings.Lists {
		field := fmt.Sprintf("blocking.lists[%d]", index)
		if list.Name == "" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.name is required", field))
		}
		if list.Path == "" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.path is required", field))
		}
		if list.URL != "" {
			if err := blockcompiler.ValidateURL(list.URL); err != nil {
				validationErrors = append(validationErrors, fmt.Errorf("%s.url: %w", field, err))
			}
		}
		if err := blockcompiler.ValidateFormat(list.Format); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("%s.format: %w", field, err))
		}
		if _, duplicate := seenLists[list.Name]; duplicate {
			validationErrors = append(validationErrors, fmt.Errorf("duplicate block list name %q", list.Name))
		}
		seenLists[list.Name] = struct{}{}
	}
	validationErrors = append(validationErrors, validatePolicyDomains("blocking.allowed_domains", settings.AllowedDomains)...)
	validationErrors = append(validationErrors, settings.validateRuleSets()...)
	validationErrors = append(validationErrors, validateHolds(settings.Holds)...)
	return append(validationErrors, settings.validateResponse()...)
}

// validatePolicyDomains checks blocked or allowed domains, each a name or a
// "*." wildcard.
func validatePolicyDomains(field string, domains []string) []error {
	var validationErrors []error
	for index, domain := range domains {
		if _, err := dnsname.Normalize(strings.TrimPrefix(domain, "*.")); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("%s[%d]: %w", field, index, err))
		}
	}
	return validationErrors
}

// validateResponse checks how blocked queries are answered and who skips
// blocking.
func (settings Blocking) validateResponse() []error {
	var validationErrors []error
	if settings.UpdateInterval.Duration <= 0 {
		validationErrors = append(validationErrors, errors.New("blocking.update_interval must be positive"))
	}
	if settings.ResponseType != "nxdomain" && settings.ResponseType != "zero" && settings.ResponseType != "custom" {
		validationErrors = append(validationErrors, errors.New("blocking.response_type must be nxdomain, zero, or custom"))
	}
	if settings.ResponseType == "custom" && len(settings.CustomAddresses) == 0 {
		validationErrors = append(validationErrors, errors.New("blocking.custom_addresses must not be empty for a custom response"))
	}
	for index, address := range settings.CustomAddresses {
		if parsed, err := netip.ParseAddr(address); err != nil || parsed.Zone() != "" {
			validationErrors = append(validationErrors, fmt.Errorf("blocking.custom_addresses[%d] must be an IP address", index))
		}
	}
	// migrateBypassClients leaves behind only the entries it could not read.
	for index := range settings.BypassClients {
		validationErrors = append(validationErrors, fmt.Errorf("blocking.bypass_clients[%d] must be an IP address or CIDR network", index))
	}
	return validationErrors
}

func validServerLogLevel(level string) bool {
	switch level {
	case "debug", "info", "warn", "error":
		return true
	default:
		return false
	}
}

// Validate reports every problem with dynamic DNS settings.
func (settings DynamicDNS) Validate() error {
	return errors.Join(settings.validate()...)
}

func (settings DynamicDNS) validate() []error {
	var validationErrors []error
	if settings.Interval.Duration < minimumDynamicDNSInterval {
		validationErrors = append(validationErrors, fmt.Errorf("dynamic_dns.interval must be at least %s", minimumDynamicDNSInterval))
	}
	for _, endpoint := range []struct {
		field string
		value string
	}{{"ipv4_url", settings.IPv4URL}, {"ipv6_url", settings.IPv6URL}} {
		parsed, err := url.Parse(endpoint.value)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			validationErrors = append(validationErrors, fmt.Errorf("dynamic_dns.%s must be an absolute HTTPS URL without credentials", endpoint.field))
		}
	}
	seenProviders := make(map[string]struct{}, len(settings.Publishers))
	seenRecords := make(map[string]struct{})
	for publisherIndex, publisher := range settings.Publishers {
		publisherField := fmt.Sprintf("dynamic_dns.publishers[%d]", publisherIndex)
		if publisher.Provider == "" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.provider is required", publisherField))
		} else if !dnsprovider.Supported(publisher.Provider) {
			validationErrors = append(validationErrors, fmt.Errorf("%s.provider %q is not supported", publisherField, publisher.Provider))
		} else if _, duplicate := seenProviders[publisher.Provider]; duplicate {
			validationErrors = append(validationErrors, fmt.Errorf("dynamic DNS provider %q is configured more than once", publisher.Provider))
		}
		seenProviders[publisher.Provider] = struct{}{}
		if len(publisher.Records) == 0 {
			validationErrors = append(validationErrors, fmt.Errorf("%s.records requires at least one record", publisherField))
		}
		zonePolicies := make(map[string]DynamicDNSRecord)
		for recordIndex, record := range publisher.Records {
			field := fmt.Sprintf("%s.records[%d]", publisherField, recordIndex)
			if record.Zone == "" {
				validationErrors = append(validationErrors, fmt.Errorf("%s.zone is required", field))
			} else if _, err := dnsname.Normalize(record.Zone); err != nil {
				validationErrors = append(validationErrors, fmt.Errorf("%s.zone: %w", field, err))
			}
			if record.Name == "" {
				validationErrors = append(validationErrors, fmt.Errorf("%s.name is required", field))
			} else if _, err := dnsname.Normalize(record.Name); err != nil {
				validationErrors = append(validationErrors, fmt.Errorf("%s.name: %w", field, err))
			} else if record.Zone != "" && record.Name != record.Zone && !strings.HasSuffix(record.Name, "."+record.Zone) {
				validationErrors = append(validationErrors, fmt.Errorf("%s.name must belong to its zone", field))
			}
			if !record.IPv4 && !record.IPv6 {
				validationErrors = append(validationErrors, fmt.Errorf("%s must publish IPv4, IPv6, or both", field))
			}
			if err := dnsprovider.ValidateRecordTTL(publisher.Provider, record.TTL); err != nil {
				validationErrors = append(validationErrors, fmt.Errorf("%s.ttl %w", field, err))
			}
			if first, found := zonePolicies[record.Zone]; found {
				if record.IPv4 != first.IPv4 || record.IPv6 != first.IPv6 || record.TTL != first.TTL {
					validationErrors = append(validationErrors, fmt.Errorf("%s policy must match the other records in zone %q", field, record.Zone))
				}
			} else {
				zonePolicies[record.Zone] = record
			}
			for _, candidate := range []struct {
				recordType string
				enabled    bool
			}{{"A", record.IPv4}, {"AAAA", record.IPv6}} {
				key := record.Name + "\x00" + candidate.recordType
				if candidate.enabled {
					if _, duplicate := seenRecords[key]; duplicate {
						validationErrors = append(validationErrors, fmt.Errorf("duplicate dynamic DNS %s record %q", candidate.recordType, record.Name))
					}
					seenRecords[key] = struct{}{}
				}
			}
		}
	}
	if settings.Enabled && len(settings.Publishers) == 0 {
		validationErrors = append(validationErrors, errors.New("dynamic_dns.publishers requires at least one provider when enabled"))
	}
	return validationErrors
}

// Validate reports every problem with the UniFi settings. The setup wizard
// calls it before persisting so the operator sees the same rules the loader
// enforces.
func (settings UniFi) Validate() error {
	return errors.Join(settings.validate()...)
}

func (settings UniFi) validate() []error {
	validationErrors := settings.RouterSync.validate("unifi")
	if settings.Enabled {
		if settings.ControllerURL == "" {
			validationErrors = append(validationErrors, errors.New("unifi.controller_url is required when unifi.enabled is true"))
		} else if !absoluteWebURL(settings.ControllerURL) {
			validationErrors = append(validationErrors, errors.New("unifi.controller_url must be an absolute http or https URL"))
		}
	}
	return validationErrors
}

// Validate reports every problem with the OPNsense settings.
func (settings OPNsense) Validate() error {
	return errors.Join(settings.validate()...)
}

func (settings OPNsense) validate() []error {
	if reflect.ValueOf(settings).IsZero() {
		return nil
	}
	validationErrors := settings.RouterSync.validate("opnsense")
	if settings.Enabled {
		if settings.URL == "" {
			validationErrors = append(validationErrors, errors.New("opnsense.url is required when opnsense.enabled is true"))
		} else if !absoluteWebURL(settings.URL) {
			validationErrors = append(validationErrors, errors.New("opnsense.url must be an absolute http or https URL"))
		}
	}
	return validationErrors
}

func absoluteWebURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Host != "" && (parsed.Scheme == "http" || parsed.Scheme == "https")
}

// validate checks the shared router settings, naming each key under section.
func (settings RouterSync) validate(section string) []error {
	var validationErrors []error
	if settings.Interval.Duration < minimumRouterInterval {
		validationErrors = append(validationErrors, fmt.Errorf("%s.interval must be at least %s", section, minimumRouterInterval))
	}
	if timeout := settings.Timeout.Duration; timeout != 0 && (timeout < MinimumUniFiTimeout || timeout > MaximumUniFiTimeout) {
		validationErrors = append(validationErrors, fmt.Errorf("%s.timeout must be between %s and %s", section, Duration{MinimumUniFiTimeout}, Duration{MaximumUniFiTimeout}))
	}
	for _, source := range settings.Sources {
		if source != "reservations" && source != "active" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.sources contains unsupported source %q", section, source))
		}
	}
	if settings.Enabled && len(settings.Sources) == 0 {
		validationErrors = append(validationErrors, fmt.Errorf("%s.sources must contain reservations, active, or both", section))
	}
	// A zone reached by more than one network needs the network in its names,
	// or two devices with the same hostname on different VLANs overwrite one
	// another every sync.
	networksPerZone := make(map[string]int, len(settings.Networks))
	for _, network := range settings.ActiveNetworks() {
		networksPerZone[network.Zone]++
	}
	seenIDs := make(map[string]struct{}, len(settings.Networks))
	for index, network := range settings.Networks {
		field := fmt.Sprintf("%s.networks[%d]", section, index)
		if network.ID == "" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.id is required", field))
		} else if _, duplicate := seenIDs[network.ID]; duplicate {
			validationErrors = append(validationErrors, fmt.Errorf("duplicate %s network mapping %q", section, network.ID))
		}
		seenIDs[network.ID] = struct{}{}
		if network.Zone == "" {
			validationErrors = append(validationErrors, fmt.Errorf("%s.zone is required", field))
		} else if _, err := dnsname.Normalize(network.Zone); err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("%s.zone: %w", field, err))
		}
		template, err := routers.ParseTemplate(network.HostnameTemplate)
		if err != nil {
			validationErrors = append(validationErrors, fmt.Errorf("%s.hostname_template: %w", field, err))
			continue
		}
		if !network.Enabled {
			continue
		}
		if networksPerZone[network.Zone] > 1 && !template.UsesNetwork() {
			validationErrors = append(validationErrors, fmt.Errorf(
				"%s.hostname_template must contain {{network}} because more than one network publishes into %s",
				field, network.Zone))
		}
	}
	return validationErrors
}

// ValidateClusterAdvertiseURL validates the trusted endpoint used for cluster
// enrollment and synchronization. An empty URL leaves clustering disabled.
func ValidateClusterAdvertiseURL(value string) error {
	if value == "" {
		return nil
	}
	advertiseURL, err := url.Parse(value)
	if err != nil || !strings.EqualFold(advertiseURL.Scheme, "https") || advertiseURL.Host == "" ||
		advertiseURL.User != nil || advertiseURL.RawQuery != "" || advertiseURL.Fragment != "" {
		return errors.New("cluster.advertise_url must be an absolute https URL without credentials, query, or fragment")
	}
	return nil
}

func validateTCPListenerConflicts(configuration Config) error {
	targets := make(map[string]string)
	var conflicts []error
	listeners := []struct {
		field     string
		addresses []string
	}{
		{field: "server.http_listen", addresses: []string{configuration.Server.HTTPListen}},
		{field: "server.https_listen", addresses: []string{configuration.Server.HTTPSListen}},
		{field: "server.dns_listen", addresses: configuration.Server.DNSListen},
		{field: "encrypted_dns.dot_listen", addresses: configuration.EncryptedDNS.DoTListen},
		{field: "encrypted_dns.doh_listen", addresses: configuration.EncryptedDNS.DoHListen},
	}
	for _, listener := range listeners {
		for _, address := range listener.addresses {
			if address == "" {
				continue
			}
			if existing, duplicate := targets[address]; duplicate {
				if listener.field == "encrypted_dns.doh_listen" && existing == "server.https_listen" {
					// The public console/API and DoH intentionally share one TLS
					// listener. The web server dispatches /dns-query directly to
					// the DNS handler while keeping every other route protected.
					continue
				}
				conflicts = append(conflicts, fmt.Errorf("TCP listener %s conflicts with %s at %s", listener.field, existing, address))
				continue
			}
			targets[address] = listener.field
		}
	}
	return errors.Join(conflicts...)
}

// validateUDPListenerConflicts rejects a DNS-over-QUIC endpoint that would
// contend for a UDP port already claimed by the plain DNS listener.
func validateUDPListenerConflicts(configuration Config) error {
	claimed := make(map[string]string, len(configuration.Server.DNSListen))
	for _, address := range configuration.Server.DNSListen {
		if address != "" {
			claimed[address] = "server.dns_listen"
		}
	}
	var conflicts []error
	for _, address := range configuration.EncryptedDNS.DoQListen {
		if address == "" {
			continue
		}
		if existing, duplicate := claimed[address]; duplicate {
			conflicts = append(conflicts, fmt.Errorf("UDP listener encrypted_dns.doq_listen conflicts with %s at %s", existing, address))
			continue
		}
		claimed[address] = "encrypted_dns.doq_listen"
	}
	return errors.Join(conflicts...)
}

// encryptedListenerCount reports how many encrypted DNS endpoints need the
// shared TLS certificate.
func (encrypted EncryptedDNS) encryptedListenerCount() int {
	return len(encrypted.DoTListen) + len(encrypted.DoHListen) + len(encrypted.DoQListen)
}

// SharesHTTPSWithDoH reports whether the public HTTPS console listener also
// serves the standard DNS-over-HTTPS endpoint at /dns-query.
func (configuration Config) SharesHTTPSWithDoH() bool {
	if configuration.Server.HTTPSListen == "" {
		return false
	}
	return slices.Contains(configuration.EncryptedDNS.DoHListen, configuration.Server.HTTPSListen)
}

// DedicatedDoHListeners returns DoH endpoints that need their own listener.
// An endpoint shared with the HTTPS console is opened by the web server.
func (configuration Config) DedicatedDoHListeners() []string {
	listeners := make([]string, 0, len(configuration.EncryptedDNS.DoHListen))
	for _, address := range configuration.EncryptedDNS.DoHListen {
		if address != configuration.Server.HTTPSListen {
			listeners = append(listeners, address)
		}
	}
	return listeners
}

func (configuration *Config) normalize() {
	configuration.migrateBypassClients()
	configuration.normalizeClients()
	configuration.normalizeAlerts()
	configuration.Updates.normalize()
	configuration.Database.Driver = strings.ToLower(strings.TrimSpace(configuration.Database.Driver))
	configuration.ServerLog.Level = strings.ToLower(strings.TrimSpace(configuration.ServerLog.Level))
	configuration.Backup.Directory = strings.TrimSpace(configuration.Backup.Directory)
	configuration.Backup.RunAt = strings.TrimSpace(configuration.Backup.RunAt)
	configuration.Server.HTTPSListen = strings.TrimSpace(configuration.Server.HTTPSListen)
	configuration.Server.DNSListen = uniqueTrimmed(configuration.Server.DNSListen)
	configuration.Resolver.normalize()
	configuration.EncryptedDNS.normalize()
	// A hand-written enabled = true means the server was set up.
	configuration.MCP.Configured = configuration.MCP.Configured || configuration.MCP.Enabled
	configuration.MCP.Tools = normalizeMCPTools(configuration.MCP.Tools)
	configuration.MCP.Group = strings.TrimSpace(configuration.MCP.Group)
	configuration.normalizeDynamicDNS()
	configuration.normalizeUniFi()
	configuration.normalizeOPNsense()
	configuration.DHCP.Normalize()
	configuration.normalizeInsights()
	configuration.Security.SecretKeyFile = strings.TrimSpace(configuration.Security.SecretKeyFile)
	configuration.Cluster.DataDirectory = strings.TrimSpace(configuration.Cluster.DataDirectory)
	configuration.Cluster.NodeName = strings.TrimSpace(configuration.Cluster.NodeName)
	configuration.Cluster.AdvertiseURL = strings.TrimRight(strings.TrimSpace(configuration.Cluster.AdvertiseURL), "/")
	configuration.Cluster.TrustAnchorFile = strings.TrimSpace(configuration.Cluster.TrustAnchorFile)
	normalizeTSIGKeys(configuration.TSIGKeys)
	configuration.Blocking.normalize()
}

func (settings *Resolver) normalize() {
	settings.Recursion = strings.ToLower(strings.TrimSpace(settings.Recursion))
	if settings.Recursion == "" {
		settings.Recursion = "private"
	}
	settings.RecursionClients = uniqueTrimmed(settings.RecursionClients)
	settings.Forwarders = uniqueTrimmed(settings.Forwarders)
	settings.Mode = strings.ToLower(strings.TrimSpace(settings.Mode))
	if settings.Mode == "" {
		settings.Mode = "forward"
	}
	settings.ForwarderOrder = strings.ToLower(strings.TrimSpace(settings.ForwarderOrder))
	if settings.ForwarderOrder == "" {
		settings.ForwarderOrder = forwarding.OrderRoundRobin
	}
	settings.RootHints = uniqueTrimmed(settings.RootHints)
	settings.DNSSECTrustAnchors = uniqueTrimmed(settings.DNSSECTrustAnchors)
	settings.DNSSECNegativeTrustAnchors = uniqueDomainsAllowRoot(settings.DNSSECNegativeTrustAnchors)
	for index := range settings.Routes {
		route := &settings.Routes[index]
		route.Domain = normalizeDomain(route.Domain)
		route.Forwarders = uniqueTrimmed(route.Forwarders)
	}
	slices.SortFunc(settings.Routes, func(left, right ForwardRoute) int {
		return strings.Compare(left.Domain, right.Domain)
	})
	for index := range settings.Hosts {
		host := &settings.Hosts[index]
		host.Name = normalizeDomain(host.Name)
		host.Addresses = uniqueAddresses(host.Addresses)
		if host.TTL == 0 {
			host.TTL = defaultHostTTL
		}
	}
	slices.SortFunc(settings.Hosts, func(left, right HostOverride) int {
		return strings.Compare(left.Name, right.Name)
	})
}

func (settings *EncryptedDNS) normalize() {
	settings.DoTListen = uniqueTrimmed(settings.DoTListen)
	settings.DoHListen = uniqueTrimmed(settings.DoHListen)
	settings.DoQListen = uniqueTrimmed(settings.DoQListen)
	settings.CertificateMode = strings.ToLower(strings.TrimSpace(settings.CertificateMode))
	if settings.CertificateMode == "" {
		settings.CertificateMode = defaultCertificateMode
	}
	settings.CertificateFile = strings.TrimSpace(settings.CertificateFile)
	settings.PrivateKeyFile = strings.TrimSpace(settings.PrivateKeyFile)
	settings.MinimumVersion = strings.TrimSpace(settings.MinimumVersion)
	acme := &settings.ACME
	acme.Email = strings.TrimSpace(acme.Email)
	acme.Domains = uniqueTrimmed(acme.Domains)
	acme.DirectoryURL = strings.TrimSpace(acme.DirectoryURL)
	acme.DNSProvider = strings.ToLower(strings.TrimSpace(acme.DNSProvider))
	acme.DNSZone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(acme.DNSZone)), ".")
	acme.StorageDirectory = strings.TrimSpace(acme.StorageDirectory)
	if acme.DirectoryURL == "" {
		acme.DirectoryURL = defaultACMEDirectoryURL
	}
	if acme.StorageDirectory == "" {
		acme.StorageDirectory = defaultACMEStorageDir
	}
	if acme.RenewBefore.Duration == 0 {
		acme.RenewBefore.Duration = defaultACMERenewBefore
	}
}

func normalizeTSIGKeys(keys []TSIGKey) {
	for index := range keys {
		key := &keys[index]
		key.Name = strings.ToLower(dns.Fqdn(strings.TrimSpace(key.Name)))
		key.Algorithm = canonicalTSIGAlgorithm(key.Algorithm)
		key.Secret = strings.TrimSpace(key.Secret)
	}
	slices.SortFunc(keys, func(left, right TSIGKey) int {
		return strings.Compare(left.Name, right.Name)
	})
}

func (settings *Blocking) normalize() {
	settings.Domains = normalizePolicyDomains(settings.Domains)
	settings.AllowedDomains = normalizePolicyDomains(settings.AllowedDomains)
	settings.ResponseType = strings.ToLower(strings.TrimSpace(settings.ResponseType))
	if settings.ResponseType == "" {
		settings.ResponseType = "nxdomain"
	}
	if settings.UpdateInterval.Duration == 0 {
		settings.UpdateInterval.Duration = defaultBlockListUpdate
	}
	settings.CustomAddresses = uniqueAddresses(settings.CustomAddresses)
	settings.BypassClients = uniqueTrimmed(settings.BypassClients)
	settings.normalizeRuleSets()
	settings.Holds = normalizeHolds(settings.Holds)
	for index := range settings.Lists {
		settings.Lists[index].normalize()
	}
	slices.SortFunc(settings.Lists, func(left, right BlockList) int {
		return strings.Compare(left.Name, right.Name)
	})
}

func (list *BlockList) normalize() {
	list.Name = strings.TrimSpace(list.Name)
	list.Path = strings.TrimSpace(list.Path)
	list.URL = strings.TrimSpace(list.URL)
	if list.Path == "" && list.URL != "" {
		list.Path = blockcompiler.CachePath(list.URL)
	}
	list.Format = strings.ToLower(strings.TrimSpace(list.Format))
	if list.Format == "" {
		list.Format = string(blockcompiler.FormatAuto)
	}
	if replacement, ok := blockcompiler.RetiredURLs[list.URL]; ok {
		// Keep the cached hosts file usable until the replacement list downloads.
		list.URL = replacement
		if list.Format == string(blockcompiler.FormatHosts) {
			list.Format = string(blockcompiler.FormatAuto)
		}
	}
}

// normalizePolicyDomains normalizes, sorts and deduplicates block or allow
// list domains, dropping any that normalize to nothing.
func normalizePolicyDomains(domains []string) []string {
	normalized := make([]string, 0, len(domains))
	for _, domain := range domains {
		if domain := normalizePolicyDomain(domain); domain != "" {
			normalized = append(normalized, domain)
		}
	}
	slices.Sort(normalized)
	return slices.Compact(normalized)
}

// ValidateTSIGSecret reports whether a shared secret is usable. The console and
// the configuration loader both apply it so a key rejected on one path cannot
// slip in through the other.
func ValidateTSIGSecret(secret string) error {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secret))
	if err != nil || len(decoded) < 16 {
		return errors.New("must be base64 encoding at least 128 bits")
	}
	return nil
}

func canonicalTSIGAlgorithm(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return dns.HmacSHA256
	}
	return dns.Fqdn(value)
}

func (configuration Config) BlockListPaths(baseDirectory string) []string {
	paths := make([]string, 0, len(configuration.Blocking.Lists))
	for _, list := range configuration.Blocking.Lists {
		path := list.Path
		if !filepath.IsAbs(path) {
			path = filepath.Join(baseDirectory, path)
		}
		paths = append(paths, filepath.Clean(path))
	}
	return paths
}

func (configuration Config) ReloadDependencyPaths(baseDirectory string) []string {
	paths := configuration.BlockListPaths(baseDirectory)
	if configuration.EncryptedDNS.CertificateMode == "acme" {
		certificate, privateKey := configuration.EncryptedDNSCertificatePaths(baseDirectory)
		paths = append(paths, certificate, privateKey)
	}
	for _, path := range []string{
		configuration.EncryptedDNS.CertificateFile,
		configuration.EncryptedDNS.PrivateKeyFile,
		configuration.Cluster.TrustAnchorFile,
	} {
		if path == "" {
			continue
		}
		paths = append(paths, resolvePath(baseDirectory, path))
	}
	return paths
}

func (configuration Config) EncryptedDNSCertificatePaths(baseDirectory string) (string, string) {
	if configuration.EncryptedDNS.CertificateMode == "acme" {
		directory := resolvePath(baseDirectory, configuration.EncryptedDNS.ACME.StorageDirectory)
		return filepath.Join(directory, "certificate.pem"), filepath.Join(directory, "private-key.pem")
	}
	return resolveOptionalPath(baseDirectory, configuration.EncryptedDNS.CertificateFile),
		resolveOptionalPath(baseDirectory, configuration.EncryptedDNS.PrivateKeyFile)
}

func (configuration Config) SecuritySecretKeyPath(baseDirectory string) string {
	return resolveOptionalPath(baseDirectory, configuration.Security.SecretKeyFile)
}

// BackupDirectoryPath resolves the local archive directory through the same
// configuration-relative rules as Sable's other filesystem settings.
func (configuration Config) BackupDirectoryPath(baseDirectory string) string {
	return resolvePath(baseDirectory, configuration.Backup.Directory)
}

// AdvertisedBaseURL is the address other nodes and browsers are told to reach
// this one at, preferring what the operator configured over what can be guessed
// from the listeners.
func (configuration Config) AdvertisedBaseURL() string {
	if configuration.Cluster.AdvertiseURL != "" {
		return configuration.Cluster.AdvertiseURL
	}
	if configuration.Server.HTTPSListen != "" {
		return "https://" + configuration.Server.HTTPSListen
	}
	return "http://" + configuration.Server.HTTPListen
}

// OIDCRedirectURL is the callback this node hands the provider. Every node uses
// the same path, so the only thing that differs between them is the host, which
// each one already knows. That is what lets the rest of the [oidc] section be
// identical cluster-wide while the callback stays node-local.
func (configuration Config) OIDCRedirectURL() string {
	if override := strings.TrimSpace(configuration.OIDC.RedirectURL); override != "" {
		return override
	}
	return strings.TrimRight(configuration.AdvertisedBaseURL(), "/") + OIDCCallbackPath
}

func (configuration Config) ClusterDataPath(baseDirectory string) string {
	return resolvePath(baseDirectory, configuration.Cluster.DataDirectory)
}

func (configuration Config) ClusterTrustAnchorPath(baseDirectory string) string {
	return resolveOptionalPath(baseDirectory, configuration.Cluster.TrustAnchorFile)
}

func (encrypted EncryptedDNS) MinimumTLSVersion() uint16 {
	if encrypted.MinimumVersion == "1.2" {
		return tls.VersionTLS12
	}
	return tls.VersionTLS13
}

func resolveOptionalPath(baseDirectory, path string) string {
	if path == "" {
		return ""
	}
	return resolvePath(baseDirectory, path)
}

func resolvePath(baseDirectory, path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(baseDirectory, path)
	}
	return filepath.Clean(path)
}

func (configuration *Config) normalizeUniFi() {
	settings := &configuration.UniFi
	settings.ControllerURL = strings.TrimRight(strings.TrimSpace(settings.ControllerURL), "/")
	settings.Site = strings.TrimSpace(settings.Site)
	if settings.Site == "" {
		settings.Site = defaultUniFiSite
	}
	settings.normalize()
}

// normalizeOPNsense tidies a set-up OPNsense section. One never set up is
// left empty, so it stays out of the file.
func (configuration *Config) normalizeOPNsense() {
	settings := &configuration.OPNsense
	settings.URL = strings.TrimRight(strings.TrimSpace(settings.URL), "/")
	if reflect.ValueOf(*settings).IsZero() {
		return
	}
	settings.normalize()
}

func (settings *RouterSync) normalize() {
	if settings.Interval.Duration <= 0 {
		settings.Interval.Duration = defaultRouterInterval
	}
	settings.CAFile = strings.TrimSpace(settings.CAFile)
	sources := make([]string, 0, len(settings.Sources))
	for _, source := range settings.Sources {
		source = strings.ToLower(strings.TrimSpace(source))
		if source != "" && !slices.Contains(sources, source) {
			sources = append(sources, source)
		}
	}
	slices.Sort(sources)
	settings.Sources = sources
	for index := range settings.Networks {
		network := &settings.Networks[index]
		network.ID = strings.TrimSpace(network.ID)
		network.Name = strings.TrimSpace(network.Name)
		network.Zone = normalizeDomain(network.Zone)
		network.HostnameTemplate = strings.TrimSpace(network.HostnameTemplate)
		if network.HostnameTemplate == "" {
			network.HostnameTemplate = routers.DefaultHostnameTemplate
		}
		if network.TTL == 0 {
			network.TTL = defaultRouterRecordTTL
		}
	}
	slices.SortFunc(settings.Networks, func(left, right RouterNetwork) int {
		if compared := strings.Compare(left.Zone, right.Zone); compared != 0 {
			return compared
		}
		return strings.Compare(left.ID, right.ID)
	})
}

func (configuration *Config) normalizeDynamicDNS() {
	settings := &configuration.DynamicDNS
	settings.Provider = strings.ToLower(strings.TrimSpace(settings.Provider))
	if len(settings.Publishers) == 0 && (settings.Provider != "" || len(settings.Records) > 0) {
		settings.Publishers = []DynamicDNSPublisher{{Provider: settings.Provider, Records: settings.Records}}
	}
	settings.Provider = ""
	settings.Records = nil
	if settings.Interval.Duration <= 0 {
		settings.Interval.Duration = defaultDynamicDNSInterval
	}
	settings.IPv4URL = strings.TrimSpace(settings.IPv4URL)
	if settings.IPv4URL == "" {
		settings.IPv4URL = defaultIPv4DiscoveryURL
	}
	settings.IPv6URL = strings.TrimSpace(settings.IPv6URL)
	if settings.IPv6URL == "" {
		settings.IPv6URL = defaultIPv6DiscoveryURL
	}
	for publisherIndex := range settings.Publishers {
		publisher := &settings.Publishers[publisherIndex]
		publisher.Provider = strings.ToLower(strings.TrimSpace(publisher.Provider))
		for recordIndex := range publisher.Records {
			record := &publisher.Records[recordIndex]
			record.Zone = normalizeDomain(record.Zone)
			record.Name = normalizeDynamicDNSName(record.Name)
			if record.TTL == 0 {
				record.TTL = defaultDynamicDNSRecordTTL
			}
		}
		slices.SortFunc(publisher.Records, func(left, right DynamicDNSRecord) int {
			if compared := strings.Compare(left.Zone, right.Zone); compared != 0 {
				return compared
			}
			return strings.Compare(left.Name, right.Name)
		})
	}
	slices.SortFunc(settings.Publishers, func(left, right DynamicDNSPublisher) int {
		return strings.Compare(left.Provider, right.Provider)
	})
}

func normalizeDynamicDNSName(name string) string {
	name = strings.Trim(strings.ToLower(strings.TrimSpace(name)), ".")
	normalized, err := dnsname.Normalize(name)
	if err != nil {
		// Preserve invalid input for validation instead of silently changing the
		// RRset Sable would own (for example, stripping a wildcard label).
		return name
	}
	return normalized
}

func normalizeDomain(domain string) string {
	domain = strings.TrimPrefix(strings.TrimSpace(domain), "*.")
	normalized, err := dnsname.Normalize(domain)
	if err != nil {
		return strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
	}
	return normalized
}

func normalizePolicyDomain(domain string) string {
	domain = strings.TrimSpace(domain)
	wildcard := strings.HasPrefix(domain, "*.")
	domain = strings.TrimPrefix(domain, "*.")
	normalized, err := dnsname.Normalize(domain)
	if err != nil {
		normalized = strings.Trim(strings.ToLower(domain), ".")
	}
	if wildcard && normalized != "" {
		return "*." + normalized
	}
	return normalized
}

func parseDNSSECTrustAnchor(value string) (dns.RR, error) {
	fields := strings.Fields(value)
	if len(fields) < 5 {
		return nil, errors.New("must be an owner name followed by a DS or DNSKEY record")
	}
	owner := strings.ToLower(strings.TrimSpace(fields[0]))
	if owner != "." {
		normalized, err := dnsname.Normalize(owner)
		if err != nil {
			return nil, fmt.Errorf("owner: %w", err)
		}
		owner = normalized
	}
	recordType := strings.ToUpper(fields[1])
	if recordType != "DS" && recordType != "DNSKEY" {
		return nil, errors.New("record type must be DS or DNSKEY")
	}
	record, err := dns.NewRR(fmt.Sprintf("%s 0 IN %s", dns.Fqdn(owner), strings.Join(fields[1:], " ")))
	if err != nil {
		return nil, fmt.Errorf("parse record: %w", err)
	}
	return record, nil
}

func validateAddress(field, address string) error {
	if strings.TrimSpace(address) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if _, _, err := net.SplitHostPort(address); err != nil {
		return fmt.Errorf("%s must be host:port: %w", field, err)
	}
	return nil
}

// validateForwarder accepts exactly what the resolver can dial, by checking
// with the parser it uses: an optional udp://, tcp://, tls:// (DNS over TLS,
// RFC 7858), quic:// (DNS over QUIC, RFC 9250), or https:// (DNS over HTTPS,
// RFC 8484) scheme, a host with an optional port (and path for https://), and
// an optional bootstrap address in parentheses.
//
// A DNS over HTTPS forwarder named by host name needs its bootstrap address.
// tls:// and quic:// forwarders named by host name were accepted before
// bootstrap addresses existed, so they still load, with a warning from
// ForwarderWarnings, and only new ones are refused (see NewForwarderErrors).
func validateForwarder(field, endpoint string) error {
	if strings.TrimSpace(endpoint) == "" {
		return fmt.Errorf("%s is required", field)
	}
	upstream, err := forwarding.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	// this-server names the local resolver in FWD records. As an upstream it
	// would send every query straight back to Sable.
	if strings.EqualFold(upstream.Host(), forwarding.ThisServer) {
		return fmt.Errorf("%s cannot forward to %s", field, forwarding.ThisServer)
	}
	if upstream.Protocol == "https" && upstream.NeedsBootstrap() {
		return fmt.Errorf("%s: %w", field, forwarding.ErrNeedsBootstrap)
	}
	return nil
}

// forwarderFields lists every forwarder in the configuration with the field
// that holds it.
func (configuration Config) forwarderFields() (fields, forwarders []string) {
	for index, forwarder := range configuration.Resolver.Forwarders {
		fields = append(fields, fmt.Sprintf("resolver.forwarders[%d]", index))
		forwarders = append(forwarders, forwarder)
	}
	for routeIndex, route := range configuration.Resolver.Routes {
		for index, forwarder := range route.Forwarders {
			fields = append(fields, fmt.Sprintf("resolver.routes[%d].forwarders[%d]", routeIndex, index))
			forwarders = append(forwarders, forwarder)
		}
	}
	return fields, forwarders
}

// ForwarderWarnings describes forwarders that load but should be changed: an
// encrypted forwarder named by host name with no bootstrap address, which
// Sable can only reach by looking the name up through the system resolver,
// often Sable itself.
func (configuration Config) ForwarderWarnings() []string {
	var warnings []string
	fields, forwarders := configuration.forwarderFields()
	for index, forwarder := range forwarders {
		if upstream, err := forwarding.Parse(forwarder); err == nil && upstream.NeedsBootstrap() {
			warnings = append(warnings, fmt.Sprintf("%s %q has no bootstrap address; add the server's IP address in parentheses, "+
				"as in %q", fields[index], forwarder, upstream.String()+" (192.0.2.53)"))
		}
	}
	return warnings
}

// NewForwarderErrors refuses forwarders that candidate adds over active and
// that would need the system resolver to find. Ones already in active stay
// accepted so a configuration that predates bootstrap addresses can still be
// edited.
func NewForwarderErrors(active, candidate Config) []error {
	_, existing := active.forwarderFields()
	known := make(map[string]struct{}, len(existing))
	for _, forwarder := range existing {
		known[strings.TrimSpace(forwarder)] = struct{}{}
	}
	var refused []error
	fields, forwarders := candidate.forwarderFields()
	for index, forwarder := range forwarders {
		if _, found := known[strings.TrimSpace(forwarder)]; found {
			continue
		}
		if err := forwarding.CheckBootstrap(forwarder); err != nil {
			refused = append(refused, fmt.Errorf("%s: %w", fields[index], err))
		}
	}
	return refused
}

// CheckNewForwarder applies the rules a forwarder being added must meet: the
// ones every saved forwarder meets, and a bootstrap address for an encrypted
// forwarder named by host name (see NewForwarderErrors).
func CheckNewForwarder(forwarder string) error {
	if err := validateForwarder("forwarder", forwarder); err != nil {
		return err
	}
	return forwarding.CheckBootstrap(forwarder)
}

func validateRootHint(field, address string) error {
	if err := validateAddress(field, address); err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(address)
	parsed, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || parsed.Zone() != "" {
		return fmt.Errorf("%s must use an IPv4 or IPv6 address", field)
	}
	return nil
}

func isLoopbackListener(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	parsed := net.ParseIP(host)
	return parsed != nil && parsed.IsLoopback()
}

func uniqueTrimmed(values []string) []string {
	unique := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, exists := unique[trimmed]; exists {
			continue
		}
		unique[trimmed] = struct{}{}
		result = append(result, trimmed)
	}
	return result
}

func uniqueDomainsAllowRoot(values []string) []string {
	unique := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		normalized := "."
		if strings.TrimSpace(value) != "." {
			normalized = normalizeDomain(value)
		}
		if normalized == "" {
			continue
		}
		if _, exists := unique[normalized]; exists {
			continue
		}
		unique[normalized] = struct{}{}
		result = append(result, normalized)
	}
	return result
}

func uniqueAddresses(values []string) []string {
	unique := make(map[netip.Addr]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		address, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil {
			trimmed := strings.TrimSpace(value)
			if trimmed != "" {
				result = append(result, trimmed)
			}
			continue
		}
		address = address.Unmap()
		if _, exists := unique[address]; exists {
			continue
		}
		unique[address] = struct{}{}
		result = append(result, address.String())
	}
	return result
}

// Marshal encodes a configuration back to TOML. Restoring a backup onto a node
// that has to point at a different database rewrites the file this way, so the
// configuration the node boots with names the database it can actually reach.
func Marshal(configuration Config) ([]byte, error) {
	encoded, err := toml.Marshal(configuration)
	if err != nil {
		return nil, fmt.Errorf("encode TOML: %w", err)
	}
	return encoded, nil
}

func AbsolutePath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve configuration path: %w", err)
	}
	return absolute, nil
}

// normalizeMCPTools lowercases the tools and keeps them in the order the
// console lists them, once each. Unknown names are kept so validation can
// name them.
func normalizeMCPTools(tools []string) []string {
	result := make([]string, 0, len(tools))
	for _, known := range MCPTools {
		if slices.ContainsFunc(tools, func(tool string) bool { return strings.EqualFold(strings.TrimSpace(tool), known) }) {
			result = append(result, known)
		}
	}
	for _, tool := range tools {
		tool = strings.ToLower(strings.TrimSpace(tool))
		if tool != "" && !slices.Contains(MCPTools, tool) && !slices.Contains(result, tool) {
			result = append(result, tool)
		}
	}
	return result
}
