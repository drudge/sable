// Package unifi reads networks, DHCP reservations, and connected clients from
// a UniFi controller so Sable can publish them as authoritative DNS records.
// It also reads the controller's own devices, which name hardware in Insights
// but are never published.
package unifi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/drudge/sable/internal/outbound"
	"github.com/drudge/sable/internal/routers"
)

const (
	// DefaultRequestTimeout is how long one controller request may take when
	// the operator has not chosen a limit. Listing every known client on a
	// busy console can take tens of seconds, so it is generous.
	DefaultRequestTimeout = 90 * time.Second
	maximumResponseSize   = 32 << 20
	userAgent             = "Sable DNS UniFi synchronizer"
)

// ErrUnauthorized reports credentials the controller rejected. The console
// turns this into setup guidance rather than a generic failure.
var ErrUnauthorized = errors.New("unifi controller rejected the supplied credentials")

// Credentials authenticate against a controller. An API key is preferred; the
// local account is a fallback for controllers too old to issue keys.
type Credentials struct {
	APIKey   string `json:"api_key,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// Configured reports whether at least one usable credential is present.
func (credentials Credentials) Configured() bool {
	if strings.TrimSpace(credentials.APIKey) != "" {
		return true
	}
	return strings.TrimSpace(credentials.Username) != "" && strings.TrimSpace(credentials.Password) != ""
}

// Options describe one controller.
type Options struct {
	ControllerURL string
	Site          string
	Credentials   Credentials
	// CAFile pins the controller's certificate authority. UniFi consoles ship
	// a self-signed certificate, so operators either pin it here or accept the
	// risk with InsecureSkipVerify.
	CAFile             string
	InsecureSkipVerify bool
	// Timeout limits each controller request, from connecting to reading the
	// whole reply. Zero means DefaultRequestTimeout.
	Timeout time.Duration
}

// Client reads inventory from a UniFi controller.
type Client struct {
	baseURL     *url.URL
	site        string
	credentials Credentials
	http        *http.Client

	mu           sync.Mutex
	loggedIn     bool
	csrfToken    string
	loginAttempt bool
}

// New builds a client. It fails fast on an unusable controller URL or CA file
// so the setup wizard can report the problem before any network call.
func New(options Options) (*Client, error) {
	raw := strings.TrimSpace(options.ControllerURL)
	if raw == "" {
		return nil, errors.New("controller URL is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("controller URL: %w", err)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, fmt.Errorf("controller URL scheme %q must be http or https", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, errors.New("controller URL must include a host")
	}
	parsed = &url.URL{Scheme: parsed.Scheme, Host: parsed.Host}
	if !options.Credentials.Configured() {
		return nil, errors.New("an API key or a local account username and password are required")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: options.InsecureSkipVerify}
	if path := strings.TrimSpace(options.CAFile); path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read controller CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("controller CA file %s contains no certificates", path)
		}
		tlsConfig.RootCAs = pool
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("prepare controller cookie jar: %w", err)
	}
	site := strings.TrimSpace(options.Site)
	if site == "" {
		site = "default"
	}
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = DefaultRequestTimeout
	}
	return &Client{
		baseURL:     parsed,
		site:        site,
		credentials: options.Credentials,
		http: &http.Client{
			Timeout: timeout,
			Jar:     jar,
			// The API key rides in X-API-KEY, which net/http would carry to
			// whatever host a redirect names.
			CheckRedirect: outbound.CheckRedirect,
			Transport: &http.Transport{
				TLSClientConfig:     tlsConfig,
				MaxIdleConnsPerHost: 4,
				// The client lives from one sync to the next, so a connection
				// idle longer than the gap between them is let go.
				IdleConnTimeout:     90 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
	}, nil
}

// Close lets go of the client's idle connections. The client still works
// afterwards, opening new ones as it needs them.
func (client *Client) Close() { client.http.CloseIdleConnections() }

// Inventory reads the networks, reservations, and active clients in one pass.
// A client is kept from one sync to the next, so each pass may log in once
// more: the session from the last one may have expired since.
func (client *Client) Inventory(ctx context.Context) (routers.Inventory, error) {
	client.mu.Lock()
	client.loginAttempt = false
	client.mu.Unlock()
	networks, err := client.networks(ctx)
	if err != nil {
		return routers.Inventory{}, err
	}
	reserved, err := client.reservedHosts(ctx)
	if err != nil {
		return routers.Inventory{}, err
	}
	active, err := client.activeClients(ctx)
	if err != nil {
		return routers.Inventory{}, err
	}
	connected := stations(active)
	hosts := routers.PlaceHosts(networks, routers.WithoutDisplacedReservations(routers.MergeHosts(reserved, activeHosts(active)), connected))
	return routers.Inventory{Networks: networks, Hosts: hosts, Gear: client.gear(ctx), Stations: routers.PlaceStations(networks, connected)}, nil
}

type networkPayload struct {
	ID    string `json:"_id"`
	AltID string `json:"id"`
	// LegacyID is the MongoDB ObjectID that Network 11 moved out of _id when
	// it switched _id to a UUID, and ExternalID is another UUID it added.
	LegacyID   string `json:"legacy_id"`
	ExternalID string `json:"external_id"`
	Name       string `json:"name"`
	Purpose    string `json:"purpose"`
	Enabled    *bool  `json:"enabled"`
	Subnet     string `json:"ip_subnet"`
	Subnet6    string `json:"ipv6_subnet"`
	// DHCPEnabled is whether the controller runs the network's DHCP server,
	// and DNSEnabled whether it hands out the DNS servers listed after it
	// rather than the gateway.
	DHCPEnabled bool   `json:"dhcpd_enabled"`
	DNSEnabled  bool   `json:"dhcpd_dns_enabled"`
	DNS1        string `json:"dhcpd_dns_1"`
	DNS2        string `json:"dhcpd_dns_2"`
	DNS3        string `json:"dhcpd_dns_3"`
	DNS4        string `json:"dhcpd_dns_4"`
}

// dns lists the DNS servers the network's DHCP is set to hand out, in order.
func (payload networkPayload) dns() []netip.Addr {
	if !payload.DNSEnabled {
		return nil
	}
	var servers []netip.Addr
	for _, value := range []string{payload.DNS1, payload.DNS2, payload.DNS3, payload.DNS4} {
		address, err := netip.ParseAddr(strings.TrimSpace(value))
		if err == nil && !address.IsUnspecified() {
			servers = append(servers, address.Unmap())
		}
	}
	return servers
}

// identity picks the ID a network is known by, and the other IDs the
// controller also uses for it. Network 11 changed _id from an ObjectID to a
// UUID and kept the old value in legacy_id, so the legacy ID wins: it is what
// every mapping saved before the upgrade holds, and it is still reported. The
// rest are aliases, because clients and new mappings can name the network by
// any of them.
func (payload networkPayload) identity() (id string, aliases []string) {
	for _, candidate := range []string{payload.LegacyID, payload.ID, payload.AltID, payload.ExternalID} {
		candidate = strings.TrimSpace(candidate)
		switch {
		case candidate == "":
		case id == "":
			id = candidate
		case candidate != id && !slices.Contains(aliases, candidate):
			aliases = append(aliases, candidate)
		}
	}
	return id, aliases
}

func (client *Client) networks(ctx context.Context) ([]routers.Network, error) {
	entries, err := list[networkPayload](ctx, client, "rest/networkconf")
	if err != nil {
		return nil, fmt.Errorf("read UniFi networks: %w", err)
	}
	networks := make([]routers.Network, 0, len(entries))
	for _, entry := range entries {
		id, aliases := entry.identity()
		if id == "" || entry.Name == "" {
			continue
		}
		if entry.Enabled != nil && !*entry.Enabled {
			continue
		}
		network := routers.Network{
			ID: id, Aliases: aliases, Name: entry.Name, Slug: routers.SanitizeLabel(entry.Name), Purpose: entry.Purpose,
			DHCP: entry.DHCPEnabled, DHCPDNS: entry.dns(),
		}
		for _, candidate := range []string{entry.Subnet, entry.Subnet6} {
			for _, field := range strings.Fields(candidate) {
				prefix, err := netip.ParsePrefix(field)
				if err != nil {
					continue
				}
				// The controller writes a subnet as the gateway's own address
				// and the prefix length, as in 192.168.1.1/24.
				if gateway := prefix.Addr().Unmap(); gateway.Is4() && !network.Gateway.IsValid() && gateway != prefix.Masked().Addr() {
					network.Gateway = gateway
				}
				network.Subnets = append(network.Subnets, prefix.Masked())
			}
		}
		if !network.Addressable() {
			continue
		}
		networks = append(networks, network)
	}
	return networks, nil
}

type clientPayload struct {
	MAC        string `json:"mac"`
	Name       string `json:"name"`
	Hostname   string `json:"hostname"`
	IP         string `json:"ip"`
	FixedIP    string `json:"fixed_ip"`
	UseFixedIP bool   `json:"use_fixedip"`
	NetworkID  string `json:"network_id"`
	// OverrideNetworkID pins a client to one network wherever it connects, and
	// LastNetworkID is where the controller last saw it. Reservations usually
	// carry one of these instead of network_id, so they stand in when the
	// preferred field is absent.
	OverrideNetworkID      string `json:"virtual_network_override_id"`
	OverrideNetworkEnabled bool   `json:"virtual_network_override_enabled"`
	LastNetworkID          string `json:"last_connection_network_id"`
	// IPv6Addresses is every IPv6 address the controller has observed on the
	// client, link-local noise included. Only active clients carry it.
	IPv6Addresses []string `json:"ipv6_addresses"`
	// ProductLine names Ubiquiti's own hardware that joins as a client, such
	// as "unifi-drive" for a UNAS.
	ProductLine string `json:"product_line"`
	// DeviceCategory is the controller's fingerprint category for the client,
	// Confidence how sure it is from 0 to 100, and FingerprintOverride whether
	// the operator chose the device type by hand.
	DeviceCategory      *int `json:"dev_cat"`
	Confidence          int  `json:"confidence"`
	FingerprintOverride bool `json:"fingerprint_override"`
	// LastSeen is when the controller last heard from an active client, in
	// Unix seconds, and Uptime how many seconds it has been connected. The
	// byte counters run from when it connected; a wired client carries its
	// own under wired- names.
	LastSeen     number `json:"last_seen"`
	Uptime       number `json:"uptime"`
	Wired        bool   `json:"is_wired"`
	TxBytes      number `json:"tx_bytes"`
	RxBytes      number `json:"rx_bytes"`
	WiredTxBytes number `json:"wired-tx_bytes"`
	WiredRxBytes number `json:"wired-rx_bytes"`
}

// number reads a count from the controller. Controllers have written the same
// field as an integer, a float, and a string across releases, and a counter
// that cannot be read is only missing evidence, so a value it cannot parse
// reads as zero rather than failing the whole inventory.
type number uint64

func (value *number) UnmarshalJSON(data []byte) error {
	text := strings.Trim(strings.TrimSpace(string(data)), `"`)
	parsed, err := strconv.ParseFloat(text, 64)
	if err != nil || parsed < 0 || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed > math.MaxInt64 {
		*value = 0
		return nil
	}
	*value = number(parsed)
	return nil
}

// fingerprintTypes are the controller's fingerprint categories whose meaning
// is plain, as Insights device types. Ubiquiti does not publish the list, so
// it holds only the categories whose members on a real network all agreed; a
// category it lacks suggests nothing.
var fingerprintTypes = map[int]string{
	1: "computer", 9: "camera", 20: "streaming-player", 31: "tv", 44: "phone", 45: "watch",
	46: "computer", 48: "storage", 51: "smart-home", 52: "smart-speaker", 53: "lighting",
	57: "camera", 73: "speaker", 77: "smart-home", 144: "smart-home", 146: "printer",
	182: "server", 183: "smart-home",
}

// broadFingerprints are categories the controller uses for many kinds of
// device, such as 51 for most smart home gear, doorbells and cameras
// included. They hint at a type but cannot carry an operator's choice.
var broadFingerprints = map[int]bool{51: true}

// fingerprint reads the device type the controller suggests for a client.
func (payload clientPayload) fingerprint() (kind string, confidence int, set bool) {
	if payload.DeviceCategory == nil {
		return "", 0, false
	}
	kind = fingerprintTypes[*payload.DeviceCategory]
	if kind == "" {
		return "", 0, false
	}
	return kind, min(max(payload.Confidence, 0), 100), payload.FingerprintOverride && !broadFingerprints[*payload.DeviceCategory]
}

// kind reads what a client is, when it is Ubiquiti hardware the controller
// recognizes.
func (payload clientPayload) kind() string {
	if strings.EqualFold(strings.TrimSpace(payload.ProductLine), "unifi-drive") {
		return "storage"
	}
	return ""
}

// networkID resolves the network an entry belongs to. The controller fills
// network_id on active clients but usually leaves it empty on reservations,
// which would otherwise strand a device the operator explicitly configured.
func (payload clientPayload) networkID() string {
	if payload.OverrideNetworkEnabled {
		if id := strings.TrimSpace(payload.OverrideNetworkID); id != "" {
			return id
		}
	}
	if id := strings.TrimSpace(payload.NetworkID); id != "" {
		return id
	}
	return strings.TrimSpace(payload.LastNetworkID)
}

func (client *Client) reservedHosts(ctx context.Context) ([]routers.Host, error) {
	entries, err := list[clientPayload](ctx, client, "rest/user")
	if err != nil {
		return nil, fmt.Errorf("read UniFi reservations: %w", err)
	}
	hosts := make([]routers.Host, 0, len(entries))
	for _, entry := range entries {
		if !entry.UseFixedIP {
			continue
		}
		if host, ok := entry.host(entry.FixedIP, true); ok {
			hosts = append(hosts, host)
		}
	}
	return hosts, nil
}

// activeClients reads the clients connected right now.
func (client *Client) activeClients(ctx context.Context) ([]clientPayload, error) {
	active, err := list[clientPayload](ctx, client, "stat/sta")
	if err != nil {
		return nil, fmt.Errorf("read UniFi clients: %w", err)
	}
	return active, nil
}

// activeHosts turns the connected clients with a usable name into hosts.
func activeHosts(active []clientPayload) []routers.Host {
	hosts := make([]routers.Host, 0, len(active))
	for _, entry := range active {
		address := entry.IP
		if entry.UseFixedIP && entry.FixedIP != "" {
			address = entry.FixedIP
		}
		if host, ok := entry.host(address, entry.UseFixedIP); ok {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

// stations turns every connected client into a station, named or not. A
// client needs a hardware address and a usable address to be one.
func stations(active []clientPayload) []routers.Station {
	found := make([]routers.Station, 0, len(active))
	for _, entry := range active {
		mac := strings.ToLower(strings.TrimSpace(entry.MAC))
		address, err := netip.ParseAddr(strings.TrimSpace(entry.IP))
		if mac == "" || err != nil || address.IsUnspecified() {
			continue
		}
		name := strings.TrimSpace(entry.Name)
		if name == "" {
			name = strings.TrimSpace(entry.Hostname)
		}
		station := routers.Station{
			MAC: mac, Name: name, Address: address.Unmap(), IPv6: publishableIPv6(entry.IPv6Addresses),
			NetworkID: entry.networkID(), Wired: entry.Wired,
			Uptime: time.Duration(min(uint64(entry.Uptime), uint64(math.MaxInt64/int64(time.Second)))) * time.Second,
			Bytes:  max(uint64(entry.TxBytes)+uint64(entry.RxBytes), uint64(entry.WiredTxBytes)+uint64(entry.WiredRxBytes)),
		}
		if entry.LastSeen > 0 {
			station.LastSeen = time.Unix(int64(entry.LastSeen), 0).UTC()
		}
		found = append(found, station)
	}
	slices.SortFunc(found, func(left, right routers.Station) int { return strings.Compare(left.MAC, right.MAC) })
	return found
}

type devicePayload struct {
	MAC       string `json:"mac"`
	Name      string `json:"name"`
	IP        string `json:"ip"`
	Type      string `json:"type"`
	ShortName string `json:"shortname"`
}

// kind reads what a device is. The controller files its UPS units under
// switches, so the model's short name, such as UPS23, has to say so.
func (payload devicePayload) kind() string {
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(payload.ShortName)), "UPS") {
		return "ups"
	}
	switch strings.ToLower(strings.TrimSpace(payload.Type)) {
	case "ugw", "udm", "uxg":
		return "gateway"
	case "usw":
		return "switch"
	case "uap":
		return "access point"
	}
	return ""
}

// gear reads the controller's adopted devices, which its client list leaves
// out. It is best effort: a controller that will not list its devices still
// has clients worth publishing, so a failure here yields no gear rather than
// failing the whole read.
func (client *Client) gear(ctx context.Context) []routers.Host {
	var payload struct {
		Data []devicePayload `json:"data"`
	}
	if err := client.get(ctx, "stat/device", &payload); err != nil {
		return nil
	}
	gear := make([]routers.Host, 0, len(payload.Data))
	for _, entry := range payload.Data {
		mac := strings.ToLower(strings.TrimSpace(entry.MAC))
		name := strings.TrimSpace(entry.Name)
		address, err := netip.ParseAddr(strings.TrimSpace(entry.IP))
		if mac == "" || name == "" || err != nil || address.IsUnspecified() {
			continue
		}
		gear = append(gear, routers.Host{MAC: mac, Hostname: name, Address: address.Unmap(), Kind: entry.kind()})
	}
	return gear
}

func (payload clientPayload) host(rawAddress string, reserved bool) (routers.Host, bool) {
	address, err := netip.ParseAddr(strings.TrimSpace(rawAddress))
	if err != nil || !address.IsValid() || address.IsUnspecified() {
		return routers.Host{}, false
	}
	name := strings.TrimSpace(payload.Name)
	if name == "" {
		name = strings.TrimSpace(payload.Hostname)
	}
	if routers.SanitizeLabel(name) == "" {
		return routers.Host{}, false
	}
	host := routers.Host{
		MAC:       strings.ToLower(strings.TrimSpace(payload.MAC)),
		Hostname:  name,
		Address:   address.Unmap(),
		IPv6:      publishableIPv6(payload.IPv6Addresses),
		NetworkID: payload.networkID(),
		Reserved:  reserved,
		Kind:      payload.kind(),
	}
	host.Fingerprint, host.FingerprintConfidence, host.FingerprintSet = payload.fingerprint()
	return host, true
}

// publishableIPv6 keeps the observed IPv6 addresses worth naming: global
// unicast and unique-local addresses, deduplicated and sorted so one
// controller read compares equal to the next. Link-local, loopback,
// multicast, and IPv4-mapped forms identify nothing durable and are dropped.
func publishableIPv6(values []string) []netip.Addr {
	addresses := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		address, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil {
			continue
		}
		address = address.Unmap()
		if !address.Is6() || !address.IsGlobalUnicast() {
			continue
		}
		addresses = append(addresses, address)
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	addresses = slices.Compact(addresses)
	if len(addresses) == 0 {
		return nil
	}
	return addresses
}

// list reads an endpoint whose answer decides which records are published. The
// controller can report a failure in the body of a 200 response, and reading
// that as an empty list would retire every host, so only a response that
// carries a list, empty or not, counts as one.
func list[T any](ctx context.Context, client *Client, endpoint string) ([]T, error) {
	var payload struct {
		Meta struct {
			// ResultCode is nil when the controller leaves it out.
			ResultCode *string `json:"rc"`
		} `json:"meta"`
		Data []T `json:"data"`
	}
	if err := client.get(ctx, endpoint, &payload); err != nil {
		return nil, err
	}
	if code := payload.Meta.ResultCode; code != nil && !strings.EqualFold(*code, "ok") {
		return nil, fmt.Errorf("controller reported a failure for %s", endpoint)
	}
	if payload.Data == nil {
		return nil, fmt.Errorf("controller response for %s has no data", endpoint)
	}
	return payload.Data, nil
}

// get calls a Network application endpoint, authenticating with the API key
// when one is configured and falling back to a local-account session when the
// controller rejects it.
func (client *Client) get(ctx context.Context, endpoint string, target any) error {
	response, err := client.do(ctx, endpoint)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		drain(response.Body)
		if err := client.login(ctx); err != nil {
			return err
		}
		response, err = client.do(ctx, endpoint)
		if err != nil {
			return err
		}
		defer response.Body.Close()
	}
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		return ErrUnauthorized
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("controller returned %s for %s", response.Status, endpoint)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumResponseSize+1))
	if err != nil {
		return fmt.Errorf("read controller response: %w", err)
	}
	if len(body) > maximumResponseSize {
		return fmt.Errorf("controller response for %s exceeds %d MiB", endpoint, maximumResponseSize>>20)
	}
	if err := json.Unmarshal(body, target); err != nil {
		return fmt.Errorf("decode controller response for %s: %w", endpoint, err)
	}
	return nil
}

func (client *Client) do(ctx context.Context, endpoint string) (*http.Response, error) {
	target := client.baseURL.JoinPath("proxy", "network", "api", "s", client.site, endpoint)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build controller request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent)
	client.mu.Lock()
	if key := strings.TrimSpace(client.credentials.APIKey); key != "" && !client.loggedIn {
		request.Header.Set("X-API-KEY", key)
	}
	if client.csrfToken != "" {
		request.Header.Set("X-CSRF-Token", client.csrfToken)
	}
	client.mu.Unlock()
	response, err := client.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("contact controller: %w", err)
	}
	return response, nil
}

// login establishes a local-account session. It runs at most once per
// Inventory pass so a genuinely bad password fails instead of looping.
func (client *Client) login(ctx context.Context) error {
	client.mu.Lock()
	if client.loginAttempt {
		client.mu.Unlock()
		return ErrUnauthorized
	}
	client.loginAttempt = true
	username := strings.TrimSpace(client.credentials.Username)
	password := client.credentials.Password
	client.mu.Unlock()

	if username == "" || password == "" {
		return ErrUnauthorized
	}
	body, err := json.Marshal(map[string]string{"username": username, "password": password})
	if err != nil {
		return fmt.Errorf("encode controller login: %w", err)
	}
	target := client.baseURL.JoinPath("api", "auth", "login")
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build controller login: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent)
	response, err := client.http.Do(request)
	if err != nil {
		return fmt.Errorf("contact controller: %w", err)
	}
	defer response.Body.Close()
	drain(response.Body)
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		return ErrUnauthorized
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("controller login returned %s", response.Status)
	}
	client.mu.Lock()
	client.loggedIn = true
	if token := response.Header.Get("X-CSRF-Token"); token != "" {
		client.csrfToken = token
	}
	client.mu.Unlock()
	return nil
}

func drain(body io.Reader) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 1<<20))
}
