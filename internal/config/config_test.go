package config

import (
	"crypto/tls"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDecodeValidatesAndNormalizesTSIGKeys(t *testing.T) {
	t.Parallel()

	configuration, err := Decode(strings.NewReader(`
[[tsig_keys]]
name = "Transfer-Key"
algorithm = "hmac-sha384"
secret = "c3VwZXItc2VjcmV0LXRoaXJ0eS10d28="
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if len(configuration.TSIGKeys) != 1 || configuration.TSIGKeys[0].Name != "transfer-key." ||
		configuration.TSIGKeys[0].Algorithm != "hmac-sha384." {
		t.Fatalf("TSIG configuration = keys=%+v", configuration.TSIGKeys)
	}

	_, err = Decode(strings.NewReader(`
[[tsig_keys]]
name = "short"
secret = "dGlueQ=="
`))
	if err == nil || !strings.Contains(err.Error(), "at least 128 bits") {
		t.Fatalf("invalid TSIG Decode() error = %v", err)
	}
}

func TestDecodeRejectsZonesInTOML(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[[zones]]
name = "example.test"
`))
	if err == nil {
		t.Fatal("Decode() accepted zones in TOML")
	}
}

func TestDecodeAppliesDefaultsAndNormalizesDomains(t *testing.T) {
	t.Parallel()

	loaded, err := Decode(strings.NewReader(`
[blocking]
domains = ["Example.COM.", "example.com", " ads.example "]
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if loaded.Server.HTTPListen != defaultHTTPListen {
		t.Fatalf("HTTPListen = %q, want %q", loaded.Server.HTTPListen, defaultHTTPListen)
	}
	if !loaded.Resolver.DNSSECValidation {
		t.Fatal("DNSSECValidation = false, want secure-by-default resolver")
	}
	if !loaded.Resolver.DNSSECTrustAnchorUpdates {
		t.Fatal("DNSSECTrustAnchorUpdates = false, want RFC 5011 updates by default")
	}
	// A file from before the switch existed keeps minimizing.
	if !loaded.Resolver.QNAMEMinimization {
		t.Fatal("QNAMEMinimization = false, want QNAME minimization by default")
	}
	want := []string{"ads.example", "example.com"}
	if strings.Join(loaded.Blocking.Domains, ",") != strings.Join(want, ",") {
		t.Fatalf("Domains = %v, want %v", loaded.Blocking.Domains, want)
	}
}

func TestDecodeAppliesAndValidatesBackupPolicy(t *testing.T) {
	t.Parallel()

	defaults, err := Decode(strings.NewReader(""))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if defaults.Backup.Enabled || defaults.Backup.Directory != "data/backups" ||
		defaults.Backup.Interval.Duration != 24*time.Hour || defaults.Backup.RunAt != "02:00" || defaults.Backup.RetentionCount != 7 {
		t.Fatalf("default backup policy = %+v", defaults.Backup)
	}

	custom, err := Decode(strings.NewReader(`
[backup]
enabled = true
directory = " /srv/sable-backups "
interval = "1mo"
run_at = "23:15"
retention_count = 12
`))
	if err != nil {
		t.Fatalf("Decode() custom backup error = %v", err)
	}
	if custom.Backup.Directory != "/srv/sable-backups" || custom.Backup.Interval.Duration != 30*24*time.Hour || custom.Backup.RunAt != "23:15" || custom.Backup.RetentionCount != 12 {
		t.Fatalf("custom backup policy = %+v", custom.Backup)
	}

	for _, source := range []string{
		"[backup]\ndirectory = \"\"\n",
		"[backup]\ninterval = \"59m\"\n",
		"[backup]\nrun_at = \"25:00\"\n",
		"[backup]\nretention_count = 0\n",
	} {
		if _, err := Decode(strings.NewReader(source)); err == nil || !strings.Contains(err.Error(), "backup.") {
			t.Fatalf("Decode(%q) error = %v, want backup validation error", source, err)
		}
	}
}

func TestDecodeAppliesResolverRetryDefaultsAndValidates(t *testing.T) {
	t.Parallel()

	// Omitted retry settings fall back to the defaults, so an existing config
	// keeps working.
	loaded, err := Decode(strings.NewReader("[resolver]\nmode = \"forward\"\n"))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if loaded.Resolver.Retries != defaultResolverRetries {
		t.Fatalf("Retries = %d, want default %d", loaded.Resolver.Retries, defaultResolverRetries)
	}
	if loaded.Resolver.RetryTimeout.Duration != defaultResolverRetryWait {
		t.Fatalf("RetryTimeout = %v, want default %v", loaded.Resolver.RetryTimeout.Duration, defaultResolverRetryWait)
	}

	// Explicit values are honored.
	custom, err := Decode(strings.NewReader("[resolver]\nretries = 4\nretry_timeout = \"800ms\"\n"))
	if err != nil {
		t.Fatalf("Decode() with explicit retry settings error = %v", err)
	}
	if custom.Resolver.Retries != 4 || custom.Resolver.RetryTimeout.Duration != 800*time.Millisecond {
		t.Fatalf("retry settings = %d/%v, want 4/800ms", custom.Resolver.Retries, custom.Resolver.RetryTimeout.Duration)
	}

	// Out-of-range retries are rejected.
	if _, err := Decode(strings.NewReader("[resolver]\nretries = 0\n")); err == nil || !strings.Contains(err.Error(), "resolver.retries") {
		t.Fatalf("retries = 0 error = %v, want a resolver.retries validation error", err)
	}
	if _, err := Decode(strings.NewReader("[resolver]\nretry_timeout = \"0s\"\n")); err == nil || !strings.Contains(err.Error(), "resolver.retry_timeout") {
		t.Fatalf("retry_timeout = 0 error = %v, want a resolver.retry_timeout validation error", err)
	}
}

func TestDecodeServesStaleByDefaultAndAllowsZeroWait(t *testing.T) {
	t.Parallel()

	loaded, err := Decode(strings.NewReader("[resolver]\nmode = \"forward\"\n"))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if !loaded.Resolver.ServeStale || loaded.Resolver.CacheStaleMaxWait.Duration != defaultCacheStaleMaxWait {
		t.Fatalf("serve stale = %v, max wait = %v; want true, %v", loaded.Resolver.ServeStale, loaded.Resolver.CacheStaleMaxWait.Duration, defaultCacheStaleMaxWait)
	}
	optimistic, err := Decode(strings.NewReader("[resolver]\ncache_stale_max_wait = \"0s\"\n"))
	if err != nil || optimistic.Resolver.CacheStaleMaxWait.Duration != 0 {
		t.Fatalf("cache_stale_max_wait = 0 gave %v, %v; want 0, nil", optimistic.Resolver.CacheStaleMaxWait.Duration, err)
	}
	if _, err := Decode(strings.NewReader("[resolver]\ncache_stale_max_wait = \"-1s\"\n")); err == nil || !strings.Contains(err.Error(), "resolver.cache_stale_max_wait") {
		t.Fatalf("negative cache_stale_max_wait error = %v, want a resolver.cache_stale_max_wait validation error", err)
	}
}

func TestDecodeValidatesDNSSECResolverPolicy(t *testing.T) {
	t.Parallel()
	loaded, err := Decode(strings.NewReader(`
[resolver]
dnssec_validation = true
dnssec_trust_anchors = [". DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"]
dnssec_negative_trust_anchors = [" Corp.Example. ", "corp.example"]
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if len(loaded.Resolver.DNSSECTrustAnchors) != 1 || !slices.Equal(loaded.Resolver.DNSSECNegativeTrustAnchors, []string{"corp.example"}) {
		t.Fatalf("DNSSEC resolver policy = %+v", loaded.Resolver)
	}
	invalid := strings.ReplaceAll(`
[resolver]
dnssec_trust_anchors = [". TXT invalid"]
`, "invalid", "trust-anchor")
	if _, err := Decode(strings.NewReader(invalid)); err == nil || !strings.Contains(err.Error(), "dnssec_trust_anchors") {
		t.Fatalf("Decode() invalid trust anchor error = %v", err)
	}
}

func TestDecodeAllowsRecursiveModeWithoutForwarders(t *testing.T) {
	t.Parallel()
	loaded, err := Decode(strings.NewReader(`
[resolver]
mode = "recursive"
forwarders = []
root_hints = [" 192.0.2.1:53 ", "192.0.2.1:53"]
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if loaded.Resolver.Mode != "recursive" || len(loaded.Resolver.Forwarders) != 0 || !slices.Equal(loaded.Resolver.RootHints, []string{"192.0.2.1:53"}) {
		t.Fatalf("recursive resolver configuration = %+v", loaded.Resolver)
	}
	if _, err := Decode(strings.NewReader("[resolver]\nmode = \"forward\"\nforwarders = []\n")); err == nil || !strings.Contains(err.Error(), "forward mode") {
		t.Fatalf("forward mode without upstreams error = %v", err)
	}
	if _, err := Decode(strings.NewReader("[resolver]\nmode = \"recursive\"\nforwarders = []\nroot_hints = [\"not-an-address\"]\n")); err == nil || !strings.Contains(err.Error(), "root_hints") {
		t.Fatalf("invalid root hint error = %v", err)
	}
}

func TestDecodeRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader("[server]\nunknown = true\n"))
	if err == nil {
		t.Fatal("Decode() error = nil, want unknown field error")
	}
}

func TestDurationUnmarshalText(t *testing.T) {
	t.Parallel()

	var duration Duration
	if err := duration.UnmarshalText([]byte("1y2mo3w4d5h30m")); err != nil {
		t.Fatalf("UnmarshalText() error = %v", err)
	}
	want := 365*24*time.Hour + 2*30*24*time.Hour + 3*7*24*time.Hour + 4*24*time.Hour + 5*time.Hour + 30*time.Minute
	if duration.Duration != want {
		t.Fatalf("Duration = %s, want %s", duration.Duration, want)
	}
	marshaled, err := duration.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText() error = %v", err)
	}
	if string(marshaled) != "1y2mo3w4d5h30m0s" {
		t.Fatalf("MarshalText() = %q, want friendly fixed units", marshaled)
	}
}

func TestDecodeRejectsQueryLogBatchLargerThanBuffer(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[query_log]
buffer_size = 32
batch_size = 64
`))
	if err == nil {
		t.Fatal("Decode() error = nil, want query log validation error")
	}
}

func TestDecodeRejectsServerLogBatchLargerThanBuffer(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[server_log]
buffer_size = 32
batch_size = 64
`))
	if err == nil {
		t.Fatal("Decode() error = nil, want server log validation error")
	}
}

// Log history defaults should give a new installation useful coverage without
// requiring operators to discover and enable persistence first.
func TestDecodeDefaultsLogRetention(t *testing.T) {
	t.Parallel()

	loaded, err := Decode(strings.NewReader(""))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if !loaded.ServerLog.Enabled {
		t.Fatal("ServerLog.Enabled = false, want persistence on by default")
	}
	if loaded.QueryLog.Retention.Duration != 30*24*time.Hour {
		t.Fatalf("QueryLog.Retention = %s, want 30d", loaded.QueryLog.Retention.Duration)
	}
	if loaded.ServerLog.Retention.Duration != 60*24*time.Hour {
		t.Fatalf("ServerLog.Retention = %s, want 60d", loaded.ServerLog.Retention.Duration)
	}
	if loaded.ServerLog.Level != "info" {
		t.Fatalf("ServerLog.Level = %q, want info", loaded.ServerLog.Level)
	}
	if loaded.Statistics.Retention.Duration != 365*24*time.Hour {
		t.Fatalf("Statistics.Retention = %s, want 1y", loaded.Statistics.Retention.Duration)
	}
}

func TestDecodeRejectsNonPositiveServerLogRetention(t *testing.T) {
	t.Parallel()

	if _, err := Decode(strings.NewReader(`
[server_log]
retention = "0s"
`)); err == nil {
		t.Fatal("Decode() error = nil, want server log retention validation error")
	}
}

func TestDecodeNormalizesAndValidatesServerLogLevel(t *testing.T) {
	t.Parallel()

	loaded, err := Decode(strings.NewReader(`
[server_log]
level = " WARN "
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if loaded.ServerLog.Level != "warn" {
		t.Fatalf("ServerLog.Level = %q, want warn", loaded.ServerLog.Level)
	}
	if _, err := Decode(strings.NewReader(`
[server_log]
level = "trace"
`)); err == nil {
		t.Fatal("Decode() error = nil, want server log level validation error")
	}
}

func TestDecodeRejectsNonPositiveStatisticsRetention(t *testing.T) {
	t.Parallel()

	if _, err := Decode(strings.NewReader(`
[statistics]
retention = "0s"
`)); err == nil {
		t.Fatal("Decode() error = nil, want statistics retention validation error")
	}
}

func TestDecodeNormalizesConditionalForwardingRoutes(t *testing.T) {
	t.Parallel()

	loaded, err := Decode(strings.NewReader(`
[[resolver.routes]]
domain = " Corp.Example. "
forwarders = [" 192.0.2.53:53 ", "192.0.2.53:53"]
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if len(loaded.Resolver.Routes) != 1 || loaded.Resolver.Routes[0].Domain != "corp.example" {
		t.Fatalf("Routes = %+v, want normalized route", loaded.Resolver.Routes)
	}
	if len(loaded.Resolver.Routes[0].Forwarders) != 1 {
		t.Fatalf("route forwarders = %v, want deduplicated", loaded.Resolver.Routes[0].Forwarders)
	}
}

func TestDecodeRejectsDuplicateConditionalForwardingRoutes(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[[resolver.routes]]
domain = "corp.example"
forwarders = ["192.0.2.1:53"]

[[resolver.routes]]
domain = "CORP.EXAMPLE."
forwarders = ["192.0.2.2:53"]
`))
	if err == nil {
		t.Fatal("Decode() error = nil, want duplicate route error")
	}
}

func TestDecodeNormalizesBlockListAndResolvesRelativePath(t *testing.T) {
	t.Parallel()

	loaded, err := Decode(strings.NewReader(`
[[blocking.lists]]
name = " Local "
path = " lists/block.txt "
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	list := loaded.Blocking.Lists[0]
	if list.Name != "Local" || list.Format != "auto" {
		t.Fatalf("block list = %+v, want normalized auto list", list)
	}
	paths := loaded.BlockListPaths("/etc/sable")
	if len(paths) != 1 || paths[0] != "/etc/sable/lists/block.txt" {
		t.Fatalf("BlockListPaths() = %v", paths)
	}
}

func TestDecodeRejectsUnknownBlockListFormat(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[[blocking.lists]]
name = "bad"
path = "bad.txt"
format = "mystery"
`))
	if err == nil {
		t.Fatal("Decode() error = nil, want block list format error")
	}
}

func TestDecodeNormalizesRemoteBlockListAndBlockingPolicy(t *testing.T) {
	t.Parallel()

	loaded, err := Decode(strings.NewReader(`
[blocking]
allowed_domains = [" Safe.Example. ", " *.Wild.Example. "]
update_interval = "6h"
response_type = "CUSTOM"
response_ttl = 45
custom_addresses = [" 192.0.2.8 ", "::ffff:192.0.2.8"]
bypass_clients = [" 10.0.0.0/8 ", "192.0.2.1"]
allow_txt_report = false

[[blocking.lists]]
name = " OISD "
url = " https://big.oisd.nl/ "
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if loaded.Blocking.ResponseType != "custom" || loaded.Blocking.ResponseTTL != 45 || loaded.Blocking.UpdateInterval.Duration != 6*time.Hour {
		t.Fatalf("blocking policy = %+v", loaded.Blocking)
	}
	if got := loaded.Blocking.AllowedDomains; len(got) != 2 || got[0] != "*.wild.example" || got[1] != "safe.example" {
		t.Fatalf("allowed domains = %v", got)
	}
	if got := loaded.Blocking.CustomAddresses; len(got) != 1 || got[0] != "192.0.2.8" {
		t.Fatalf("custom addresses = %v", got)
	}
	list := loaded.Blocking.Lists[0]
	if list.Name != "OISD" || list.URL != "https://big.oisd.nl/" || list.Path == "" || list.Format != "auto" {
		t.Fatalf("remote block list = %+v", list)
	}
}

func TestDecodeRejectsInvalidBlockingPolicy(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[blocking]
response_type = "custom"
custom_addresses = []
bypass_clients = ["not-an-address"]
update_interval = "-1h"
`))
	if err == nil {
		t.Fatal("Decode() error = nil, want blocking policy validation errors")
	}
	for _, expected := range []string{"custom_addresses", "bypass_clients", "update_interval"} {
		if !strings.Contains(err.Error(), expected) {
			t.Errorf("Decode() error %q does not mention %q", err, expected)
		}
	}
}

func TestDecodeValidatesEncryptedDNS(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[encrypted_dns]
dot_listen = ["127.0.0.1:853"]
`))
	if err == nil {
		t.Fatal("Decode() error = nil, want missing certificate error")
	}

	loaded, err := Decode(strings.NewReader(`
[encrypted_dns]
doh_listen = ["127.0.0.1:443"]
certificate_file = "certs/sable.crt"
private_key_file = "certs/sable.key"
minimum_tls_version = "1.2"
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	certificate, privateKey := loaded.EncryptedDNSCertificatePaths("/etc/sable")
	if certificate != "/etc/sable/certs/sable.crt" || privateKey != "/etc/sable/certs/sable.key" {
		t.Fatalf("certificate paths = %q, %q", certificate, privateKey)
	}
	if loaded.EncryptedDNS.MinimumTLSVersion() != tls.VersionTLS12 {
		t.Fatalf("MinimumTLSVersion() = %d, want TLS 1.2", loaded.EncryptedDNS.MinimumTLSVersion())
	}
}

func TestReloadDependencyPathsIncludeEncryptedDNSCertificates(t *testing.T) {
	t.Parallel()

	configuration := Defaults()
	configuration.EncryptedDNS.CertificateFile = "tls/cert.pem"
	configuration.EncryptedDNS.PrivateKeyFile = "/run/secrets/key.pem"
	paths := configuration.ReloadDependencyPaths("/etc/sable")
	want := []string{"/etc/sable/tls/cert.pem", "/run/secrets/key.pem"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("ReloadDependencyPaths() = %v, want %v", paths, want)
	}
}

func TestDecodeRejectsTCPListenerConflicts(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[server]
dns_listen = ["127.0.0.1:8053"]

[encrypted_dns]
dot_listen = ["127.0.0.1:8053"]
certificate_file = "cert.pem"
private_key_file = "key.pem"
`))
	if err == nil {
		t.Fatal("Decode() error = nil, want TCP listener conflict")
	}
}

func TestDecodeRejectsDoQConflictWithPlainDNSUDPListener(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[server]
dns_listen = ["127.0.0.1:8053"]

[encrypted_dns]
doq_listen = ["127.0.0.1:8053"]
certificate_file = "cert.pem"
private_key_file = "key.pem"
`))
	if err == nil {
		t.Fatal("Decode() error = nil, want UDP listener conflict")
	}
}

func TestDecodeAcceptsDoQSharingTheDoTPort(t *testing.T) {
	t.Parallel()

	// DoT binds TCP and DoQ binds UDP, so the same port number is fine.
	loaded, err := Decode(strings.NewReader(`
[encrypted_dns]
dot_listen = ["127.0.0.1:853"]
doq_listen = ["127.0.0.1:853"]
certificate_file = "cert.pem"
private_key_file = "key.pem"
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if len(loaded.EncryptedDNS.DoQListen) != 1 || loaded.EncryptedDNS.DoQListen[0] != "127.0.0.1:853" {
		t.Fatalf("doq_listen = %v", loaded.EncryptedDNS.DoQListen)
	}
}

func TestDecodeRequiresACertificateForDoQ(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[encrypted_dns]
doq_listen = ["127.0.0.1:853"]
`))
	if err == nil {
		t.Fatal("Decode() error = nil, want a missing certificate failure")
	}
}

func TestDecodeNormalizesLocalHostOverrides(t *testing.T) {
	t.Parallel()

	loaded, err := Decode(strings.NewReader(`
[[resolver.hosts]]
name = " Router.Home.Arpa. "
addresses = ["192.168.1.1", "::ffff:192.168.1.1", " FD00::1 "]
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	host := loaded.Resolver.Hosts[0]
	if host.Name != "router.home.arpa" {
		t.Fatalf("host name = %q", host.Name)
	}
	if strings.Join(host.Addresses, ",") != "192.168.1.1,fd00::1" {
		t.Fatalf("host addresses = %v", host.Addresses)
	}
	if host.TTL != defaultHostTTL {
		t.Fatalf("host TTL = %d, want %d", host.TTL, defaultHostTTL)
	}
}

func TestDecodeRejectsInvalidLocalHostOverrides(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[[resolver.hosts]]
name = "router.home.arpa"
addresses = ["not-an-ip"]

[[resolver.hosts]]
name = "ROUTER.HOME.ARPA."
addresses = ["192.168.1.1"]
`))
	if err == nil {
		t.Fatal("Decode() error = nil, want address and duplicate-name errors")
	}
}

func TestSecurityDefaultsAndSecretKeyPath(t *testing.T) {
	t.Parallel()

	configuration := Defaults()
	if !configuration.Security.Enabled || configuration.Security.SessionTTL.Duration != defaultSessionTTL {
		t.Fatalf("security defaults = %+v", configuration.Security)
	}
	if got := configuration.SecuritySecretKeyPath("/etc/sable"); got != "/etc/sable/data/sable.key" {
		t.Fatalf("SecuritySecretKeyPath() = %q", got)
	}
}

func TestManagedCertificateConfigurationAndPaths(t *testing.T) {
	t.Parallel()

	configuration, err := Decode(strings.NewReader(`
[encrypted_dns]
certificate_mode = "acme"
dot_listen = ["127.0.0.1:853"]

[encrypted_dns.acme]
email = "dns-admin@example.com"
domains = ["dns.example.com", "*.example.com"]
dns_provider = "cloudflare"
dns_zone = "Example.COM."
storage_dir = "data/certificates"
renew_before = "480h"
`))
	if err != nil {
		t.Fatal(err)
	}
	certificate, key := configuration.EncryptedDNSCertificatePaths("/etc/sable")
	if certificate != "/etc/sable/data/certificates/certificate.pem" || key != "/etc/sable/data/certificates/private-key.pem" {
		t.Fatalf("managed certificate paths = %q, %q", certificate, key)
	}
	if configuration.EncryptedDNS.ACME.DNSZone != "example.com" || configuration.EncryptedDNS.ACME.DirectoryURL != defaultACMEDirectoryURL {
		t.Fatalf("managed certificate configuration = %+v", configuration.EncryptedDNS.ACME)
	}
	for _, source := range []string{
		"[encrypted_dns]\ncertificate_mode = \"acme\"\n",
		"[encrypted_dns]\ncertificate_mode = \"acme\"\n[encrypted_dns.acme]\nemail=\"admin@example.com\"\ndomains=[\"dns.example.com\"]\ndns_provider=\"unsupported\"\n",
	} {
		if _, err := Decode(strings.NewReader(source)); err == nil {
			t.Fatalf("Decode() accepted invalid managed certificate configuration:\n%s", source)
		}
	}
}

func TestHTTPSConsoleUsesPublicCertificateAndSharesPortWithDoH(t *testing.T) {
	t.Parallel()

	valid := `
[server]
https_listen = "0.0.0.0:5443"

[encrypted_dns]
certificate_file = "tls/certificate.pem"
private_key_file = "tls/private-key.pem"
`
	configuration, err := Decode(strings.NewReader(valid))
	if err != nil || configuration.Server.HTTPSListen != "0.0.0.0:5443" {
		t.Fatalf("HTTPS configuration = %+v, %v", configuration.Server, err)
	}
	shared, err := Decode(strings.NewReader(`
[server]
https_listen = "0.0.0.0:443"

[encrypted_dns]
doh_listen = ["0.0.0.0:443"]
certificate_file = "tls/certificate.pem"
private_key_file = "tls/private-key.pem"
`))
	if err != nil {
		t.Fatalf("shared HTTPS/DoH configuration: %v", err)
	}
	if !shared.SharesHTTPSWithDoH() || len(shared.DedicatedDoHListeners()) != 0 {
		t.Fatalf("shared HTTPS/DoH listeners = shared %v, dedicated %v", shared.SharesHTTPSWithDoH(), shared.DedicatedDoHListeners())
	}
	for _, invalid := range []string{
		"[server]\nhttps_listen = \"0.0.0.0:5443\"\n",
		"[server]\nhttps_listen = \"0.0.0.0:443\"\n[encrypted_dns]\ndot_listen = [\"0.0.0.0:443\"]\ncertificate_file = \"tls/certificate.pem\"\nprivate_key_file = \"tls/private-key.pem\"\n",
	} {
		if _, err := Decode(strings.NewReader(invalid)); err == nil {
			t.Fatalf("Decode() accepted invalid HTTPS listener:\n%s", invalid)
		}
	}
}

func TestClusterBootstrapDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	configuration := Defaults()
	if got := configuration.ClusterDataPath("/etc/sable"); got != "/etc/sable/data/cluster" {
		t.Fatalf("ClusterDataPath() = %q", got)
	}
	configuration.Cluster.TrustAnchorFile = "data/cluster/pki/cluster-ca.pem"
	if got := configuration.ClusterTrustAnchorPath("/etc/sable"); got != "/etc/sable/data/cluster/pki/cluster-ca.pem" {
		t.Fatalf("ClusterTrustAnchorPath() = %q", got)
	}
	loaded, err := Decode(strings.NewReader(`
[cluster]
data_dir = " local/cluster "
node_name = " dns-1 "
advertise_url = "https://dns-1.example:5380/"
`))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Cluster.DataDirectory != "local/cluster" || loaded.Cluster.NodeName != "dns-1" || loaded.Cluster.AdvertiseURL != "https://dns-1.example:5380" {
		t.Fatalf("cluster configuration = %+v", loaded.Cluster)
	}
	for _, invalid := range []string{"dns-1.example:5380", "http://dns-1.example", "ftp://dns-1.example", "https://user@dns-1.example", "https://dns-1.example?token=x"} {
		_, err := Decode(strings.NewReader("[cluster]\nadvertise_url = \"" + invalid + "\"\n"))
		if err == nil {
			t.Fatalf("Decode() accepted cluster advertise URL %q", invalid)
		}
	}
}

func TestDecodeRequiresSecureCookiesForExternalConsole(t *testing.T) {
	t.Parallel()

	_, err := Decode(strings.NewReader(`
[server]
http_listen = "0.0.0.0:5380"
`))
	if err == nil {
		t.Fatal("Decode() error = nil for external console without secure cookies")
	}
	if _, err := Decode(strings.NewReader(`
[server]
http_listen = "0.0.0.0:5380"

[security]
secure_cookies = true
`)); err != nil {
		t.Fatalf("Decode() error = %v with secure cookies", err)
	}
}

func TestDynamicDNSDefaultsNormalizationAndValidation(t *testing.T) {
	t.Parallel()

	configuration, err := Decode(strings.NewReader(`
[dynamic_dns]
enabled = true
provider = " CLOUDFLARE "
interval = "5m"

[[dynamic_dns.records]]
zone = "Example.COM."
name = "Home.Example.COM."
ipv4 = true
ipv6 = true
ttl = 300
`))
	if err != nil {
		t.Fatal(err)
	}
	settings := configuration.DynamicDNS
	publishers := settings.ConfiguredPublishers()
	if !settings.Runnable() || len(publishers) != 1 || publishers[0].Provider != "cloudflare" || settings.IPv4URL != "https://api.ipify.org" || settings.IPv6URL != "https://api6.ipify.org" {
		t.Fatalf("dynamic DNS settings = %+v", settings)
	}
	if records := settings.AllRecords(); len(records) != 1 || records[0].Zone != "example.com" || records[0].Name != "home.example.com" {
		t.Fatalf("dynamic DNS records = %+v", records)
	}
}

func TestDynamicDNSRejectsUnsafeOrAmbiguousSettings(t *testing.T) {
	t.Parallel()

	for _, source := range []string{
		"[dynamic_dns]\nenabled=true\ninterval=\"5m\"\n",
		"[dynamic_dns]\nenabled=true\nprovider=\"unsupported\"\ninterval=\"5m\"\n",
		"[dynamic_dns]\nenabled=true\nprovider=\"cloudflare\"\ninterval=\"30s\"\n",
		"[dynamic_dns]\nenabled=true\nprovider=\"cloudflare\"\ninterval=\"5m\"\nipv4_url=\"http://address.test\"\n",
		"[dynamic_dns]\nenabled=true\nprovider=\"cloudflare\"\ninterval=\"5m\"\n[[dynamic_dns.records]]\nzone=\"example.com\"\nname=\"other.test\"\nipv4=true\nttl=300\n",
		"[dynamic_dns]\nenabled=true\nprovider=\"cloudflare\"\ninterval=\"5m\"\n[[dynamic_dns.records]]\nzone=\"example.com\"\nname=\"home.example.com\"\nttl=300\n",
		"[dynamic_dns]\nenabled=true\nprovider=\"godaddy\"\ninterval=\"5m\"\n[[dynamic_dns.records]]\nzone=\"example.com\"\nname=\"home.example.com\"\nipv4=true\nttl=300\n",
		"[dynamic_dns]\nenabled=true\nprovider=\"cloudflare\"\ninterval=\"5m\"\n[[dynamic_dns.records]]\nzone=\"example.com\"\nname=\"*.example.com\"\nipv4=true\nttl=300\n",
	} {
		if _, err := Decode(strings.NewReader(source)); err == nil {
			t.Fatalf("Decode() accepted invalid dynamic DNS configuration:\n%s", source)
		}
	}
}

func TestDynamicDNSAcceptsMultipleProvidersAndZones(t *testing.T) {
	t.Parallel()
	configuration, err := Decode(strings.NewReader(`
[dynamic_dns]
enabled = true
interval = "5m"

[[dynamic_dns.publishers]]
provider = "cloudflare"

[[dynamic_dns.publishers.records]]
zone = "example.com"
name = "home.example.com"
ipv4 = true
ttl = 300

[[dynamic_dns.publishers.records]]
zone = "example.net"
name = "vpn.example.net"
ipv4 = true
ipv6 = true
ttl = 600

[[dynamic_dns.publishers]]
provider = "route53"

[[dynamic_dns.publishers.records]]
zone = "example.org"
name = "edge.example.org"
ipv6 = true
ttl = 300
`))
	if err != nil {
		t.Fatal(err)
	}
	publishers := configuration.DynamicDNS.ConfiguredPublishers()
	if len(publishers) != 2 || len(publishers[0].Records) != 2 || len(publishers[1].Records) != 1 {
		t.Fatalf("dynamic DNS publishers = %+v", publishers)
	}
}

func TestDynamicDNSDefaultTTLWorksAcrossProviders(t *testing.T) {
	t.Parallel()
	configuration, err := Decode(strings.NewReader(`
[dynamic_dns]
enabled = true
provider = "godaddy"
interval = "5m"

[[dynamic_dns.records]]
zone = "example.com"
name = "home.example.com"
ipv4 = true
`))
	if err != nil {
		t.Fatal(err)
	}
	if ttl := configuration.DynamicDNS.AllRecords()[0].TTL; ttl != 600 {
		t.Fatalf("default TTL = %d, want 600", ttl)
	}
}

func TestRecursionConfigurationDefaultsAndValidation(t *testing.T) {
	configuration, err := Decode(strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if configuration.Resolver.Recursion != "private" {
		t.Fatalf("default recursion=%q", configuration.Resolver.Recursion)
	}
	for _, input := range []string{`[resolver]
recursion="invalid"`, `[resolver]
recursion="acl"
recursion_clients=["bad"]`} {
		if _, err := Decode(strings.NewReader(input)); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
	configuration, err = Decode(strings.NewReader(`[resolver]
recursion="acl"
recursion_clients=["192.0.2.0/24"]`))
	if err != nil {
		t.Fatal(err)
	}
	copy := cloneConfig(configuration)
	copy.Resolver.RecursionClients[0] = "0.0.0.0/0"
	if configuration.Resolver.RecursionClients[0] != "192.0.2.0/24" {
		t.Fatal("candidate mutated active access policy")
	}
}

func TestResolutionCapacityConfiguration(t *testing.T) {
	defaults, err := Decode(strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if defaults.Resolver.MaxConcurrent != 1024 || defaults.Resolver.MaxConcurrentPerClient != 64 {
		t.Fatalf("capacity defaults=%+v", defaults.Resolver)
	}
	for _, input := range []string{`[resolver]
max_concurrent=0`, `[resolver]
max_concurrent=65537`, `[resolver]
max_concurrent_per_client=0`, `[resolver]
max_concurrent=10
max_concurrent_per_client=11`} {
		if _, err := Decode(strings.NewReader(input)); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
}

func TestDecodeMCPTools(t *testing.T) {
	t.Parallel()

	// A file from before tools could be chosen, such as 1.5.0-beta.12's,
	// gets the everyday tools.
	loaded, err := Decode(strings.NewReader(`
[mcp]
configured = true
enabled = true
`))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	if !slices.Equal(loaded.MCP.Tools, DefaultMCPTools()) {
		t.Fatalf("MCP.Tools = %v, want defaults", loaded.MCP.Tools)
	}
	if loaded, err = Decode(strings.NewReader(`
[mcp]
tools = [" Search_Queries ", "list_zones", "list_zones"]
`)); err != nil || !slices.Equal(loaded.MCP.Tools, []string{"list_zones", "search_queries"}) {
		t.Fatalf("normalized tools = %v, %v", loaded.MCP.Tools, err)
	}
	if loaded, err = Decode(strings.NewReader(`
[mcp]
tools = []
`)); err != nil || len(loaded.MCP.Tools) != 0 {
		t.Fatalf("empty tools = %v, %v", loaded.MCP.Tools, err)
	}
	if _, err := Decode(strings.NewReader(`
[mcp]
tools = ["everything"]
`)); err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Fatalf("unknown tool error = %v", err)
	}
}

// Forwarders are checked with the parser the resolver dials them with, so an
// encrypted upstream written the natural way is accepted and one the resolver
// cannot use is refused when it is saved rather than at query time.
func TestForwardersAcceptWhatTheResolverCanDial(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		forwarder string
		valid     bool
	}{
		{"1.1.1.1", true},
		{"1.1.1.1:53", true},
		{"[2606:4700:4700::1111]:53", true},
		{"2606:4700:4700::1111", true},
		{"tcp://1.1.1.1", true},
		{"tls://1.1.1.1", true},
		{"tls://1.1.1.1:853", true},
		{"TLS://[2620:fe::fe]:853", true},
		{"quic://94.140.14.14:853", true},
		{"https://1.1.1.1/dns-query", true},
		{"https://cloudflare-dns.com/dns-query (1.1.1.1)", true},
		{"https://dns.quad9.net (2620:fe::fe)", true},
		{"https://dns.quad9.net/dns-query", false},
		{"https://user:secret@dns.quad9.net/dns-query (9.9.9.9)", false},
		{"https://dns.quad9.net/dns-query#x (9.9.9.9)", false},
		{"https://dns.quad9.net/dns-query (dns.quad9.net)", false},
		{"http://dns.quad9.net/dns-query (9.9.9.9)", false},
		{"tls://dns.quad9.net (9.9.9.9)", true},
		{"quic://dns.adguard-dns.com (94.140.14.14)", true},
		{"tls://dns.quad9.net", true},
		{"quic://dns.adguard-dns.com", true},
		{"udp://dns.example (192.0.2.1)", false},
		{"doh://1.1.1.1", false},
		{"tls://1.1.1.1:0", false},
		{"tls://", false},
		{"this-server", false},
		{"udp://this-server:53", false},
	} {
		configuration := Defaults()
		configuration.Resolver.Mode = "forward"
		configuration.Resolver.Forwarders = []string{test.forwarder}
		configuration.Resolver.Routes = []ForwardRoute{{Domain: "corp.example", Forwarders: []string{test.forwarder}}}
		configuration.normalize()
		err := configuration.Validate()
		if (err == nil) != test.valid {
			t.Errorf("%q: error = %v, want valid %v", test.forwarder, err, test.valid)
		}
		if !test.valid && err != nil && !strings.Contains(err.Error(), "resolver.routes[0].forwarders[0]") {
			t.Errorf("%q: conditional route forwarder was not checked: %v", test.forwarder, err)
		}
	}
	configuration := Defaults()
	configuration.Resolver.Forwarders = []string{"https://dns.quad9.net/dns-query"}
	if err := configuration.Validate(); err == nil || !strings.Contains(err.Error(), "(9.9.9.9)") {
		t.Fatalf("a DoH upstream named by host should ask for a bootstrap address: %v", err)
	}
}

// TestHostnameForwardersLoadButAreNotAdded covers tls:// and quic://
// forwarders named by host name. Earlier releases accepted them, so a saved
// configuration still loads with a warning, but a new one is refused.
func TestHostnameForwardersLoadButAreNotAdded(t *testing.T) {
	t.Parallel()
	active := Defaults()
	active.Resolver.Mode = "forward"
	active.Resolver.Forwarders = []string{"tls://dns.quad9.net", "1.1.1.1"}
	active.Resolver.Routes = []ForwardRoute{{Domain: "corp.example", Forwarders: []string{"quic://dns.corp.example:853"}}}
	active.normalize()
	if err := active.Validate(); err != nil {
		t.Fatalf("a saved hostname forwarder must still load: %v", err)
	}
	warnings := active.ForwarderWarnings()
	if len(warnings) != 2 || !strings.Contains(warnings[0], "resolver.forwarders[0]") ||
		!strings.Contains(warnings[1], "resolver.routes[0].forwarders[0]") {
		t.Fatalf("warnings = %q", warnings)
	}
	if errs := NewForwarderErrors(active, active); len(errs) != 0 {
		t.Fatalf("saving unchanged forwarders refused: %v", errs)
	}

	candidate := active
	candidate.Resolver.Forwarders = []string{"tls://dns.quad9.net", "quic://dns.adguard-dns.com", "tls://dns.google (8.8.8.8)"}
	errs := NewForwarderErrors(active, candidate)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "resolver.forwarders[1]") ||
		!strings.Contains(errs[0].Error(), "in parentheses") {
		t.Fatalf("a new hostname forwarder should be refused: %v", errs)
	}
}

func TestForwarderOrder(t *testing.T) {
	t.Parallel()
	if order := Defaults().Resolver.ForwarderOrder; order != "round_robin" {
		t.Fatalf("default forwarder_order = %q", order)
	}
	for order, valid := range map[string]bool{"": true, "round_robin": true, " In_Order ": true, "fastest": true, "random": false, "parallel": false} {
		configuration := Defaults()
		configuration.Resolver.ForwarderOrder = order
		configuration.normalize()
		if err := configuration.Validate(); (err == nil) != valid {
			t.Errorf("forwarder_order %q: error = %v, want valid %v", order, err, valid)
		}
		if valid && order == "" && configuration.Resolver.ForwarderOrder != "round_robin" {
			t.Errorf("an empty forwarder_order became %q, want round_robin", configuration.Resolver.ForwarderOrder)
		}
	}
}
