# Sable configuration

Sable accepts TOML only. Unknown sections and keys are rejected so spelling
mistakes cannot silently change resolver behavior.

Durations accept Go's standard `ns`, `us`/`µs`, `ms`, `s`, `m`, and `h` units,
plus Sable's fixed-length `d`, `w`, `mo`, and `y` units. A day is 24 hours, a
week is 7 days, a month is 30 days, and a year is 365 days; `m` always means
minutes. Units can be combined, as in `1y6mo2w3d4h30m`. The same syntax is
accepted by every duration field in the console and API.

## Listeners and storage

```toml
[server]
http_listen = "127.0.0.1:5380"
dns_listen = ["127.0.0.1:8053"]
shutdown_timeout = "15s"

[database]
driver = "sqlite"
dsn = "data/sable.db"
```

Use `driver = "postgres"` with a PostgreSQL connection string for the shared
database backend. Sable supports PostgreSQL 15 and later. With
`sslmode=verify-ca` and no root certificate, Sable checks the server's
certificate against the system roots and also checks that it matches the host
name. To check only the issuer, point `sslrootcert` at your CA's certificate.

Database and administrative web-listener changes require a controlled restart.
DNS listener changes hot-reload transactionally.

## Encrypted DNS

```toml
[encrypted_dns]
dot_listen = ["0.0.0.0:853", "[::]:853"]
doh_listen = ["0.0.0.0:443", "[::]:443"]
doq_listen = ["0.0.0.0:853", "[::]:853"]
certificate_mode = "manual"
certificate_file = "certs/fullchain.pem"
private_key_file = "certs/private-key.pem"
minimum_tls_version = "1.3"
```

DoT, DoH, and DoQ are disabled when their listener arrays are empty. DoH
implements RFC 8484 at `/dns-query` using GET and POST wire format over HTTP/2
or HTTP/1.1. DoQ implements RFC 9250 with the `doq` ALPN token, one query per
bidirectional stream, and the same two-octet length prefix DNS uses over TCP.
TLS 1.3 is the default; `"1.2"` is accepted when compatibility requires it, but
DoQ always negotiates TLS 1.3 because QUIC requires it.

DoQ listens on UDP, so `doq_listen` may reuse a port already bound for TCP by
`dot_listen`, but it may not collide with a `server.dns_listen` address.

Certificate and private-key paths may be absolute or relative to the directory
containing `sable.toml`. Sable validates the key pair before opening a listener.
When either file changes, the watcher loads the complete pair and atomically
activates it for new TLS connections. A malformed replacement leaves the
last-known-good certificate and listener set active. `sable config check`
validates the referenced key pair without starting the server.

The Protocols settings page can generate an ECDSA P-256 self-signed certificate
or import an existing PEM chain and matching private key. Generated and imported
material is validated before activation, written below the configuration
directory with owner-only permissions, and the resulting paths are saved to
TOML automatically. Private-key contents are never serialized into TOML or
rendered back into the console.

Set `certificate_mode = "acme"` to let Sable issue and renew a certificate
through DNS-01. The ACME account key and issued private key remain node-local;
provider credentials are encrypted in Sable's secret vault and are never
written to TOML. Configure credentials in **Settings → Protocols**.

```toml
[encrypted_dns.acme]
email = "dns-admin@example.com"
domains = ["dns.example.com", "*.example.com"]
directory_url = "https://acme-v02.api.letsencrypt.org/directory"
dns_provider = "route53"
dns_zone = "example.com"
storage_dir = "data/tls/acme"
renew_before = "30d"
```

Built-in DNS providers are Cloudflare, Porkbun, Namecheap, GoDaddy,
DigitalOcean, Hetzner, Amazon Route 53, OVHcloud, and standards-based RFC 2136
dynamic update with TSIG. Sable checks managed certificates every 12 hours and
renews within the configured window.

## Recursive resolution and forwarding

Client recursion defaults to `recursion = "private"`: loopback, RFC 1918 IPv4,
IPv6 unique-local, and link-local source addresses, plus the IPv6 networks Sable
is attached to. This restriction also applies when upgrading a configuration
that omits the setting. Public-network clients must be explicitly allowed. It covers UDP, TCP, DoT, DoH, and DoQ, including
conditional forwarding and recursive cache hits. DoH uses the connection source;
it does not trust forwarding headers. A reverse proxy must enforce equivalent
client restrictions before forwarding to Sable.

Most home networks with IPv6 give devices global addresses from the ISP's
prefix, such as `2001:db8:1234:1500::/64`, not private ones. So private access
also covers every global IPv6 network on an interface of Sable's that is up,
isn't loopback or a tunnel, and also has a private IPv4 (or `100.64.0.0/10`)
or unique-local IPv6 address. That last rule marks a LAN. It leaves out a
hosting provider's shared network, where a server has only public addresses.
An address on a longer prefix, such as a DHCPv6 `/128`, counts as the `/64` it
sits in, and a network broader than `/48` never counts. Sable reads its
interfaces at startup and every 30 seconds, so a new prefix from the ISP is
picked up within half a minute. **Settings → Recursion** lists the networks
under **This Network**.

In a cluster, the lead hands its networks to every replica, which admits them
too. A replica in a container can't see the LAN it serves, so this is what
lets it answer the LAN's IPv6 devices. The list shows those networks as **from**
the lead.

Private access only covers networks Sable is attached to. A device on another
VLAN with its own `/64` is still refused. Insights reports it as **Lookups
refused**, and the fix is `recursion = "acl"` listing that network along with
your private ranges. Use `acl` too for the stricter behavior of earlier
releases, which left global IPv6 out entirely.

Use Settings → Recursion to choose the access policy, or configure:

```toml
[resolver]
recursion = "acl"
recursion_clients = ["192.168.1.0/24", "fd12:3456::/48", "203.0.113.10"]
```

An empty ACL denies client recursion. `recursion = "deny"` disables it entirely;
`recursion = "allow"` explicitly operates a public recursive resolver. Primary,
secondary, alias-zone, and local-host answers remain available independently of
this policy. ANAME resolution is limited to administrator-configured targets and remains
available as part of authoritative service, including requests from recursive
resolvers with RD=0. Other RD=0 queries never initiate upstream resolution or
prefetch: they receive available local/authoritative or permitted cached data,
or REFUSED on a recursive miss. The RA flag reflects client access. A lookup
refused because the policy doesn't cover the client says so in the query log:
its explanation reads **Refused: recursion not allowed**. DoH responses
use private HTTP caching so shared caches cannot reuse client-specific answers.


```toml
[resolver]
mode = "recursive"
forwarders = []
timeout = "3s"
```

In `recursive` mode, Sable starts from its bundled IANA root hints, minimizes
the QNAME exposed to parent zones, follows referrals with bailiwick-checked
glue, resolves missing name-server addresses, follows aliases, retries
authorities, and validates the result through the same DNSSEC pipeline used by
forwarded responses. Optional `root_hints` entries use `IP:port` syntax.
Conditional routes and forwarder zones continue to override direct recursion.

`qname_minimization`, on by default, is what keeps the full name from parent
zones: each zone is asked only for the next label (RFC 9156). Set it to `false`
only as an escape hatch for a DNS provider that fails on minimized questions;
every server is then asked for the full name. **Settings → Recursive Resolver
→ QNAME Minimization** sets it too.

`timeout` defaults to 3 seconds. In recursive mode it covers finding the answer
from the root down, and a name that aliases through several DNS providers can
take close to that on an empty cache; DNSSEC validation afterward has its own,
longer budget. A lookup that outlasts `timeout` still runs to completion in the
background, validated, so a retry is answered from it. A retry that arrives
while the lookup runs waits its own `timeout` on it. When no client is still
waiting as it finishes, the lookup caches its answer itself, so the next retry
is a cache hit. The client that gave up gets SERVFAIL, but that failure isn't
cached, so it can't hide the answer from the retry. A lookup that fails with no
client waiting caches its failure instead, so retries back off rather than
walk the same dead servers again. Files written before 1.5.1
saved the old 2-second default, so raise it by hand in recursive mode.

When a referral gives no addresses for its name servers, as with Route 53 and
Akamai, whose name servers live in other zones, Sable looks up two of them at
once, A and AAAA side by side.

An authoritative server gets 800 milliseconds, or `retry_timeout` if that is
shorter, before Sable asks the zone's next server; only the last server left
gets the full `retries`. A server that times out is asked last for 10 seconds,
and that doubles each time it fails again, up to 15 minutes. Some name servers
never answer from a given network, often only over IPv6, and this keeps one
from costing every lookup its wait.

A question that fails again soon after its last failure is held longer each
time: the cached SERVFAIL starts at `cache_failure_ttl` and doubles, up to five
minutes (RFC 9520). An answer ends the streak, and so does a quiet spell as long
as the last hold.

Some authorities, often load balancers, answer a type they don't serve with an
empty NOERROR and no SOA, which is neither an answer nor a referral. Sable
asks the zone's other servers first, and if they all say the same it treats
the reply as NODATA rather than failing the lookup.

Names reserved for local networks never go to the internet in recursive mode.
These are `home.arpa`, `service.arpa`, `resolver.arpa`, `local`, `localhost`,
`invalid`, `test`, `onion`, `alt`, `internal`, and the reverse zones for
private, link-local, loopback, and documentation addresses (RFC 6303). Sable
answers them itself with NXDOMAIN. The IANA servers for some of them never
reply, so asking them used to cost the whole `timeout` and end in SERVFAIL. A
zone, local host, route, or forwarder zone for one of these names still
answers it as before.

`timeout` is the budget for the whole query, not for one upstream. In forward
mode it is split evenly across the forwarders that have not been tried yet, so a
forwarder that stops answering cannot spend the entire budget on its own retries
and leave the rest of the pool with no time to be dialed. Each upstream keeps
retrying up to `retries` times within its own share, so with several forwarders
and a short `timeout` an upstream may get a single attempt before failover moves
on; raise `timeout` to keep both retries and failover.

To use upstream recursive services instead:

```toml
[resolver]
mode = "forward"
forwarders = ["1.1.1.1:53", "9.9.9.9:53"]
forwarder_order = "round_robin"
timeout = "3s"
cache_size = 65536
cache_minimum_ttl = 10
cache_maximum_ttl = 604800
cache_negative_ttl = 300
cache_failure_ttl = 10
save_cache = false
serve_stale = true
cache_stale_ttl = 259200
cache_stale_answer_ttl = 30
cache_stale_reset_ttl = 30
cache_stale_max_wait = "1800ms"
cache_prefetch_minimum_ttl = 2
cache_prefetch_trigger_ttl = 9
cache_prefetch_sample_interval = "5m"
cache_prefetch_hits_per_hour = 30
dnssec_validation = true
dnssec_trust_anchor_updates = true

[[resolver.routes]]
domain = "corp.example"
forwarders = ["10.0.0.53:53", "10.0.1.53:53"]

[[resolver.routes]]
domain = "dev.corp.example"
forwarders = ["10.2.0.53:53"]
```

A forwarder address may carry an explicit transport prefix: `udp://`, `tcp://`,
`tls://` for DNS over TLS (RFC 7858), `quic://` for DNS over QUIC (RFC 9250), or
`https://` for DNS over HTTPS (RFC 8484). The prefix is optional and defaults to
`udp`. `tls` and `quic` default to port 853, `https` to port 443, and the other
transports to port 53. A DNS over HTTPS forwarder is a URL whose path defaults to
`/dns-query`. An encrypted forwarder named by host name needs its IP address in
parentheses after it, such as `https://dns.quad9.net/dns-query (9.9.9.9)`; see
[Give a host name its IP address](guides/forwarding.md#give-a-host-name-its-ip-address).
The same protocols are valid in the protocol field of a Forwarder zone's `FWD`
record.

`forwarder_order` picks which forwarder each query tries first: `round_robin`
(the default) takes turns, `in_order` always starts at the first one listed, and
`fastest` starts at the one with the lowest smoothed response time. It applies to
conditional routes and FWD records too, within one FWD priority. See
[Choose how queries pick a forwarder](guides/forwarding.md#choose-how-queries-pick-a-forwarder).

Conditional routes match the requested name by longest DNS suffix. In the
example, `api.dev.corp.example` uses `10.2.0.53`, while
`mail.corp.example` uses the broader corporate route. Queries with no matching
route use the default forwarders.

Changing forwarding routes or default upstreams creates a clean cache. Other
compatible configuration reloads retain warm entries.

Sable clamps positive response TTLs to `cache_minimum_ttl` and
`cache_maximum_ttl`. `cache_negative_ttl` is a ceiling on how long NXDOMAIN and
other negative answers are held: RFC 2308 puts that lifetime in the zone's own
SOA record, so a zone asking to be forgotten sooner is honoured and only a zone
asking for longer is capped. `cache_failure_ttl` controls short-lived SERVFAIL
caching and may be set to `0` to disable failure caching. `serve_stale` is on
by default (RFC 8767): expired successful and negative responses remain
eligible for `cache_stale_ttl` seconds and are returned when live resolution
fails or is slow. Stale answers are returned with `cache_stale_answer_ttl`;
`cache_stale_reset_ttl` prevents an unavailable upstream from being retried
for every client query. When stale data exists, `cache_stale_max_wait` bounds
how long a client waits for live resolution before Sable returns stale and
lets the refresh finish in the background. Set it to `0` for optimistic
answers: an expired answer goes out at once and the refresh replaces it for
the next client, which keeps names that were looked up recently fast at the
cost of serving an answer up to `cache_stale_answer_ttl` seconds out of date.

With `save_cache = true`, Sable writes fresh and stale-eligible entries to the
configured SQLite or PostgreSQL backend during controlled shutdown and restores
still-valid entries at startup. DNS lookups never perform database I/O.

Popular responses are refreshed asynchronously when their remaining TTL reaches
`cache_prefetch_trigger_ttl`. Eligibility requires the original response TTL to
meet `cache_prefetch_minimum_ttl` and the observed hit rate to meet
`cache_prefetch_hits_per_hour` during `cache_prefetch_sample_interval`. Set the
trigger TTL to `0` to disable prefetching.

### Resolution capacity

`resolver.max_concurrent` defaults to 1024 outstanding requests per node and
`resolver.max_concurrent_per_client` to 64 per source IP. Both can be changed in
Settings → Recursion. The total must be 1–65536 and the client limit 1–total.
Excess misses receive REFUSED immediately; normal cache hits, blocking responses,
and local or authoritative records do not wait for capacity. Limits apply to
all transports, coalesced waiters, and ANAME target lookups. Prefetch shares the
global budget with a separate per-client allowance. Stale responses keep their
permit until the outstanding refresh finishes. Limits survive runtime reloads;
lowering a limit lets existing work finish and refuses new work until below it.

Monitor `sable_resolution_inflight`, `sable_resolution_clients`, and the
`sable_resolution_rejected_global_total` / `sable_resolution_rejected_client_total`
counters. Client tracking is bounded by active work, with no IP metric labels.
These are concurrency limits, not a packets-per-second or bandwidth limit.

### Recursive DNSSEC validation

Recursive validation is enabled by default. Sable sends validation subqueries
with DO and CD set, authenticates DS/DNSKEY chains from a configured trust
anchor, validates positive RRsets and NSEC/NSEC3 denial proofs, and returns
SERVFAIL with an Extended DNS Error for bogus data. A client that explicitly
sets CD receives the unvalidated response for diagnostics. Sable emits AD only
for a secure response and only when the client signals interest with AD or DO.

Unsigned data is accepted only from a zone Sable proves is unsigned. Like BIND,
it walks down from the trust anchor and asks for the DS record at each label of
the name until a signed proof shows a delegation with no DS. Unsigned data,
including an empty answer, found inside signed zones is bogus.

An empty `dnssec_trust_anchors` array uses the bundled current IANA root DS
anchors and, when `dnssec_trust_anchor_updates = true`, manages their successor
keys using RFC 5011. Sable persists Valid, AddPend, Missing, Revoked, and Removed
state in SQLite or PostgreSQL, refreshes according to DNSKEY TTL and signature
expiration, enforces the 30-day add/remove hold-down periods, and applies a
valid self-signed REVOKE bit immediately. State survives controlled restarts on
both supported database backends.

Setting explicit `dnssec_trust_anchors` makes those operator-provided anchors
authoritative and disables RFC 5011 application even if the update switch is
true. Use this for a private validation hierarchy; each entry contains an owner
followed by DS or DNSKEY RDATA:

```toml
[resolver]
dnssec_validation = true
dnssec_trust_anchor_updates = false
dnssec_trust_anchors = [
  ". DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
  ". DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
]
dnssec_negative_trust_anchors = ["broken.private.example"]
```

Negative trust anchors disable validation for the named subtree and should be
temporary, narrowly scoped exceptions. Forwarder and stub zones carry their own
switch, so a private forwarder does not need a configuration-file exception; see
[Authoritative zones](#authoritative-zones). Changing validation mode, anchors, or
exceptions hot-reloads transactionally and starts with a clean response cache.
Validation and managed-anchor state are included in `/api/v1/health` (for
callers with `metrics.read`), `/api/v1/policy`, the dashboard footer, and the `sable_dnssec_*` Prometheus
counters and gauges.

## Local host overrides

```toml
[[resolver.hosts]]
name = "router.home.arpa"
addresses = ["192.168.1.1", "fd00::1"]
ttl = 300

[[resolver.hosts]]
name = "nas.home.arpa"
addresses = ["192.168.1.10"]
ttl = 60
```

Local overrides accept one or more IPv4 or IPv6 addresses and answer A, AAAA,
and ANY questions. Other record types receive a successful empty response
(NODATA), preventing an upstream answer from leaking through for the locally
owned name. Names normalize through IDNA, addresses are deduplicated, and a
missing TTL defaults to 300 seconds. Local overrides take precedence over both
blocking policy and forwarding and update through the transactional TOML reload.

## Authoritative zones

Authoritative zones are control-plane data, not node configuration. Sable stores zones and ordered records transactionally in the configured SQLite or PostgreSQL database. The DNS request path never queries SQL: startup and mutations compile immutable in-memory zone indexes, then atomically publish the new runtime snapshot.

Create Primary, Secondary, Stub, Forwarder, Alias, and Catalog zones in the
console or through the zone API. Standard RFC 1035 zone files are the
import/export interchange format. The database keeps a monotonically increasing
revision and retained snapshot history per zone. Activated Primary-zone changes
also feed the bounded IXFR journal; a requester whose serial has fallen outside
that retained history receives an AXFR fallback.

TSIG keys are managed in **Settings → TSIG**. A key has two halves that are stored differently. The name and algorithm are identifiers that zones and cluster members have to agree on, so they live in `sable.toml` under `[[tsig_keys]]`. The shared secret is credential material, so it is held in the node's encrypted vault alongside DNSSEC private keys and ACME provider credentials, and never appears in the configuration file or its backups.

Leave the secret blank when adding a key and Sable generates one sized to the algorithm, shows it once so you can configure the other server, and stores nothing but the encrypted copy afterwards. Paste a secret instead when another server already owns the key. A secret cannot be read back: rotate the key if you lose it, which generates a new one and shows it the same way. A key still written as `secret = "..."` in `sable.toml` from an older release is moved into the vault on the next start and removed from the file.

A zone stores only the canonical key name it references, and the zone forms pick from the configured keys rather than accepting free text. Changing or removing a configured TSIG key is rejected while a zone still depends on it.

Primary zones require one apex SOA and at least one apex NS record. Console and RFC 2136 mutations commit one zone transaction, advance the SOA serial, re-sign DNSSEC zones when needed, atomically activate the new in-memory runtime, and send NOTIFY after activation. Zone transfers, ACLs, DNSSEC policy, rollover state references, comments, disabled records, and record expiry metadata are all durable database fields.

Open **Zones → Actions → Change Center** to inspect the retained revisions for a
zone. Each revision shows setting and record differences from its predecessor.
History access follows each snapshot's immutable zone identity, including the
preceding snapshot used for a diff. Recreating a zone with the same name does not
grant access to its earlier identity. Legacy snapshots without an identity are
visible only to readers with access to all zones.
Restoring an earlier state preserves the zone's stable identity, advances its
SOA serial beyond the current value, and saves the restored state as a new
revision; it never moves history backwards or bypasses validation, signing,
IXFR journaling, runtime activation, or NOTIFY. Catalog-managed zones are
restored through their owning catalog rather than locally.

Secondary zones perform AXFR ingestion and SOA-driven IXFR refresh. Stub zones retain their authority metadata and route queries to their primary pool. Forwarder zones use FWD records whose value is protocol, priority, and address. All types remain linkable through the zone UI.

Alias zones publish a second name for an existing record set. Pick a primary or
secondary source zone when you create one, and Sable republishes every source
record under the alias apex and keeps the copy in step on every later change to
the source. Use it when an internal and an external name have to answer
identically without maintaining two sets of records by hand.

The alias zone keeps its own apex SOA so its serial advances only when the
mirrored records actually change, which lets it be transferred to secondary
servers on its own. Mirrored records are read-only: they cannot be edited,
imported into, or changed by dynamic update, and each one carries an `alias`
source badge in the console. Record values are copied verbatim rather than
rewritten, so an alias answers with exactly the same set of records as its
source. The source zone's SOA and DNSSEC material are not copied, and an alias
zone cannot be signed or mirror another alias zone.

### Catalog zones

Catalog zones (RFC 9432) provision zones across servers without configuring each
one by hand. A catalog is an ordinary zone whose content is a list of other
zones, transferred with AXFR and IXFR like any other. Sable implements both
sides.

A **published** catalog is maintained by Sable from the zones that name it. Open
a zone's settings, pick a catalog under **Catalog Membership**, and Sable
publishes the member PTR record and the optional `group` property into the
catalog and advances its serial. Any standards-compliant secondary that
subscribes to the catalog, including BIND, Knot, PowerDNS, and NSD, then creates
those zones on its own. Membership records are maintained by Sable and cannot be
edited by hand; a disabled zone is withdrawn from its catalog until it is
enabled again.

A **subscribed** catalog is transferred from another server. Create it with the
Secondary Catalog Zone type, give it the primary servers and TSIG key that serve
it, and Sable transfers it on its SOA timers exactly like a secondary zone. Every zone the catalog lists becomes a secondary zone here, inheriting the
catalog's primary servers, protocol, TSIG key, transfer policy, and notify list.
A newly provisioned member holds no records until its own first transfer
completes, which happens within a minute or on the first NOTIFY. Zones a catalog
provisioned are read-only in the console, because any edit would be overwritten
on the next refresh.

Sable follows the RFC where it protects running zones:

- A catalog with a missing, duplicated, or unsupported `version` property, or
  with two labels pointing at one member, is left entirely unprocessed. A
  malformed transfer never removes zones a working catalog already provisioned.
- A zone this server configured locally, or that another catalog owns, is never
  adopted or removed. The console logs the conflict instead.
- A member moves between catalogs only when the catalog that owns it publishes a
  `coo` property naming the new catalog and the new catalog lists the member.
- A changed member label is treated as a removal followed by an add, so the zone
  transfers again from scratch.

Catalog zones are never answered for ordinary queries. Sable returns REFUSED for
every name in a catalog zone and serves it only over AXFR and IXFR, so the list
of zones a fleet serves is not readable by any client that can reach port 53.
Set a transfer policy and a TSIG key on the catalog the same way you would for
any other transferred zone. Catalog zones cannot be signed, cannot accept
dynamic updates, and cannot be members of another catalog.

Forwarder and stub zones validate upstream answers by default. Turn off
**Validate Responses** in the zone's DNSSEC dialog when the upstream servers
answer for a signed delegation without serving its signatures, which is normal for a private
split-horizon copy of a public zone. Without the exception those answers are
bogus, and Sable reports EDE 6 with a DS denial that carries no RRSIG. The switch
makes the zone and everything under it insecure rather than bogus, and applies
only to that subtree. The equivalent server-wide setting is
`resolver.dnssec_negative_trust_anchors`.

DNSSEC private keys remain encrypted in the database-backed secret vault. Public DNSKEY, denial, and RRSIG records live with the zone records. Sable supports managed KSK/ZSK lifecycles, NSEC and NSEC3, scheduled re-signing, parent DS confirmation, and atomic activation of signed revisions.

GET /api/v1/zones returns the active database-backed catalog. TOML containing a zones table is rejected rather than silently maintaining two sources of truth.

## Integrations: dynamic DNS

Dynamic DNS discovers the deployment's public IPv4 or IPv6 address and keeps
external A and AAAA records synchronized. Configure it from **Integrations →
Dynamic DNS** so provider credentials are encrypted in the secret vault. Those
credentials are shared with ACME DNS-01 for the same provider; give them only
the record-edit and zone-read permissions both jobs require.

```toml
[dynamic_dns]
enabled = true
interval = "5m"
ipv4_url = "https://api.ipify.org"
ipv6_url = "https://api6.ipify.org"

[[dynamic_dns.publishers]]
provider = "cloudflare"

[[dynamic_dns.publishers.records]]
zone = "example.com"
name = "home.example.com"
ipv4 = true
ipv6 = true
ttl = 600

[[dynamic_dns.publishers.records]]
zone = "example.net"
name = "vpn.example.net"
ipv4 = true
ipv6 = false
ttl = 600

[[dynamic_dns.publishers]]
provider = "route53"

[[dynamic_dns.publishers.records]]
zone = "example.org"
name = "edge.example.org"
ipv4 = true
ipv6 = true
ttl = 300
```

Each `publishers.provider` accepts `cloudflare`, `porkbun`, `namecheap`, `godaddy`,
`digitalocean`, `hetzner`, `route53`, `ovh`, or `rfc2136`. `interval` must be at
least one minute. The default is five minutes, failed attempts retry with
bounded exponential backoff, and provider writes occur only when the address,
TTL, or RRset contents differ.

Add one publisher for each external provider. A provider can appear once because
its stored credential set is shared with ACME DNS-01. A publisher can contain
records in several zones, while every record within one zone uses the same
address-family selection and TTL. Each record name must be fully qualified and
belong to its `zone`; add one entry per public name. At least one of `ipv4` or
`ipv6` must be true. Sable owns the complete RRset for each enabled name and type:
if `home.example.com`
publishes A, every A value at that name is replaced with the one discovered
address. Other types at the same name are not touched. Do not configure a name
whose A or AAAA RRset is shared with another system.

The default discovery URLs use separate IPv4-only and IPv6-only services. A
custom endpoint must be an absolute HTTPS URL without embedded credentials and
return one public address as plain text. Sable rejects private, loopback,
link-local, unspecified, and wrong-family replies. Calling any discovery
service necessarily reveals the node's source address to that service.

TTL values are normally 60–86400 seconds. GoDaddy and Porkbun require at least
600; Namecheap permits at most 60000. Namecheap also requires the caller's
current public IP in its API allow-list, so it may be unsuitable when that IP
changes without another way to update the allow-list.

Dynamic DNS sends [alerts](#alerts) of the `integrations` type. Three failed
publishes in a row send a problem alert with the last error, which clears once
a publish works. When a run finds a new public IPv4 or IPv6 address, Sable sends
a notice with the old and the new address, and it stays news for a day. The
previous address and when it changed are saved with the rest of the
publication history, so a restart does not lose them.

Only the writable cluster node discovers each needed address family once per
run and publishes it through every configured provider. A failure at one
provider does not prevent the others from being attempted. Settings and all
provider credentials replicate so a promoted replica can take over. Pausing or
removing the integration retains the last external records; removal also keeps
the shared provider credentials because certificate automation may use them.
See [the dynamic DNS guide](guides/dynamic-dns.md) for setup and reachability
checks.

## Integrations: UniFi host synchronization

Sable can publish the hosts a UniFi controller already knows about — fixed-IP
reservations and connected clients — as authoritative A, AAAA, and PTR records.
It replaces the shell scripts people otherwise run on a timer against a DNS
server's HTTP API.

Set it up from **Integrations → UniFi Host Sync** in the console. The wizard connects to
the controller, lists the networks it reports, lets you map each one to a zone,
and shows the exact records the first synchronization will write before anything
is saved. What lands in `sable.toml` looks like this:

```toml
[unifi]
enabled = true
controller_url = "https://192.168.1.1"
site = "default"
interval = "2m"
sources = ["reservations", "active"]
tls_ca_file = ""
tls_insecure = false

[[unifi.networks]]
id = "61f0c1a2b3c4d5e6f7a8b9c0"
name = "IoT"
zone = "clients.example.net"
hostname_template = "{{host}}.{{network}}.{{zone}}"
ttl = 300
reverse = true
enabled = true
```

Controller credentials never appear here. An API key, or a local account
username and password, is encrypted in the node's secret vault the moment the
wizard's first step succeeds.

**Mapping is per network.** Each UniFi network is mapped to a zone by its
controller identifier, which survives renames in UniFi. Several networks may
publish into one zone, in which case every mapping into that zone must keep
`{{network}}` in its template — otherwise the same hostname on two VLANs would
overwrite itself on every sync, and Sable rejects the configuration rather than
let that happen quietly.

**Zones are created as needed.** A mapped forward zone that does not exist is
created as a primary zone with the same apex SOA and NS records the console
would write. When `reverse` is on, Sable derives the reverse zone from the
network's own subnet — `192.168.30.0/24` becomes `30.168.192.in-addr.arpa` — and
creates that too.

**Records carry their owner.** Everything the synchronizer writes is marked with
the source `unifi`. Reconciliation only ever adds, changes, or removes records
carrying that marker, so records you add by hand in the same zone are never
touched. Those synchronized records are read-only in the zone editor, because an
edit there would be reverted by the next sync.

`sources` chooses what gets published: `reservations` for configured fixed IPs,
`active` for currently connected clients, or both. When both describe the same
device, the reservation wins. Hostnames are reduced to a single DNS label —
lowercased, with apostrophes dropped and everything else unusable replaced by
hyphens — so "Nick's iPhone" becomes `nicks-iphone`. A device whose name
survives that with nothing left produces no record, and the wizard's review step
lists every such skip.

UniFi consoles ship a self-signed certificate. Point `tls_ca_file` at its issuer
to pin it, or set `tls_insecure` to accept it unverified on a trusted network.

**Slow controllers.** `timeout` limits each request to the controller, from
connecting to reading the whole reply. It defaults to `90s` and accepts `5s` to
`10m`; the wizard's connection step calls it **Request Timeout**. Reading
reservations lists every client the controller has ever seen, which can take
tens of seconds on a busy console, so raise it if syncs fail with `context
deadline exceeded`. The key is written only when it's set. A node from before
this setting can't read it, so upgrade every node in a cluster before you set
it.

**Finding devices.** Every sync also reads each connected client's traffic,
named or not, and the DNS servers each network's DHCP hands out, so
[Insights](guides/insights.md#devices-that-dont-use-sable) can point out devices
that never ask Sable anything. `find_devices = true`, the wizard's **Use UniFi
to find devices** checkbox, runs the sync with no network mapped at all: it
reads the controller for Insights and writes no records.

Synchronization runs only on a cluster's writable node. Replicas receive the
records through normal zone replication instead of contacting the controller
themselves. The `[unifi]` section and the controller credentials still travel to
every node, so a promoted replica picks the synchronization up instead of
leaving the inherited records frozen. Point `tls_ca_file` at a path that exists
on every node.

Three failed syncs in a row send a problem [alert](#alerts) of the
`integrations` type, with the last error and the time of the last good sync.
It clears once a sync works.

## Integrations: OPNsense host synchronization

Sable can publish the devices an OPNsense firewall hands addresses to as
authoritative A, AAAA, and PTR records, the same way it does for UniFi. It
reads the firewall's interfaces, its DHCP leases and static mappings from
Dnsmasq (the default since OPNsense 26.1) or Kea, and its ARP and NDP tables,
which tell it which devices are still there and which IPv6 addresses they use.
It only ever reads: every request is a `GET`.

Set it up from **Integrations → OPNsense** in the console. What lands in
`sable.toml` looks like this:

```toml
[opnsense]
enabled = true
url = "https://192.168.1.1"
interval = "2m"
sources = ["reservations", "active"]
tls_ca_file = ""
tls_insecure = false

[[opnsense.networks]]
id = "opt1"
name = "IoT"
zone = "clients.example.net"
hostname_template = "{{host}}.{{network}}.{{zone}}"
ttl = 300
reverse = true
enabled = true
```

The section works like `[unifi]` above, key for key, with `url` in place of
`controller_url` and `site`. A network's `id` is the OPNsense interface
identifier, such as `lan` or `opt1`, and its name is the interface's
description. `reservations` publishes static mappings and `active` publishes
current leases. `timeout` defaults to `30s`.

**Finding devices.** While [Insights](guides/insights.md) is on, every sync
also ties each address the firewall knows, from leases, static mappings, and
its ARP and NDP tables, to the device's hardware address and name, so Insights
names devices after OPNsense and keeps a device's addresses together.
`find_devices = true`, the wizard's **Use OPNsense to find devices** checkbox,
runs the sync with no interface mapped: it reads the firewall for Insights and
writes no records. OPNsense reports no traffic counts, so unlike UniFi it
can't point out devices that never ask Sable anything.

The API key and secret never appear here; they're sealed in the node's secret
vault and travel to the other nodes of a cluster the way the UniFi credentials
do. OPNsense grants API keys by page rather than by action, so no key is truly
read-only. Give the key's user only these privileges:

- Status: Interfaces
- Services: Dnsmasq DNS/DHCP: Settings
- Services: DHCP: Kea(v4)
- Interfaces: Neighbors: Automatic discovery
- Diagnostics: ARP Table
- Diagnostics: NDP Table
- Lobby: Dashboard

Records are marked with the source `opnsense`, and as with UniFi only those
records are ever changed. When UniFi and OPNsense both know a device, whichever
published its name first keeps it, and the other lists the name as skipped. A
reservation in Sable's own DHCP server outranks both, and both outrank one of
its leases.

The section stays out of `sable.toml` until OPNsense is set up, because a node
from before it rejects the key. Upgrade every node in a cluster before you set
it up.

## DHCP server

Sable can hand out IPv4 addresses (DHCPv4, RFC 2131) and register each lease's
name in a zone it serves. It's off by default, and the whole section stays out
of `sable.toml` until you add a scope. [Hand out addresses with DHCP](guides/dhcp.md)
walks through setting it up and moving from another DHCP server.

```toml
[dhcp]
enabled = true

[[dhcp.scopes]]
id = "lan"                      # stable; leases refer to it
name = "LAN"
subnet = "10.0.7.0/24"
enabled = true
lease = "24h"
router = "10.0.7.1"
dns = []                        # empty: every cluster node's address on this subnet
domain = "lan.example.com"
search = []
ntp = []
routes = [{ to = "10.9.0.0/16", via = "10.0.7.2" }]
register_names = true
reverse = true
ttl = "5m"
ipv6_only_preferred = "0s"      # off; "30m" answers option 108
reserved_only = false
ignore_client_id = false
block_random_macs = false
offer_delay = "0s"
conflict_probe = "500ms"

[dhcp.scopes.boot]
next_server = "10.0.7.5"
server_name = ""
file = "undionly.kpxe"                  # default, and legacy BIOS
uefi_file = "ipxe.efi"                  # client arch (option 93) 6, 7, 9
uefi_arm64_file = "ipxe-arm64.efi"      # client arch 11
ipxe_file = "http://10.0.7.5/boot.ipxe" # user class "iPXE" (option 77)

[[dhcp.scopes.ranges]]
start = "10.0.7.100"
end = "10.0.7.179"
node = "<node id>"              # left out when not clustered

[[dhcp.scopes.reservations]]
mac = "aa:bb:cc:dd:ee:ff"
address = "10.0.7.20"
name = "nas"
comment = "rack 1"

[[dhcp.scopes.options]]
code = 44
value = ["10.0.7.5"]
```

A scope is a subnet, not an interface. A node serves it on whichever interface
has an address in it, and for relayed requests whose gateway address falls in
it.

| Key | Default | What it does |
|---|---|---|
| `id` | required | A stable identifier: lowercase letters, digits, and hyphens. Leases refer to it, so `name` can change freely. |
| `subnet` | required | An IPv4 prefix from `/8` to `/30`. Scopes can't overlap. |
| `enabled` | `true` | Turns one scope off without removing it. |
| `lease` | `24h` | Lease time, option 51. `2m` to `365d`. |
| `router` | none | Default gateway, option 3. Inside the subnet and outside every range. |
| `dns` | every node | DNS servers, option 6. Empty hands out each cluster node's address on the subnet. |
| `domain` | none | Domain name, option 15, and the zone lease names register in. The client never picks the zone. |
| `search` | none | Domain search list, option 119 (RFC 3397). |
| `ntp` | none | NTP servers, option 42. |
| `routes` | none | Classless static routes, option 121 (RFC 3442). Each `via` is inside the subnet. |
| `register_names` | `true` | Publishes an A record for each named lease. |
| `reverse` | `true` | Publishes a PTR record for each named lease. |
| `ttl` | `5m` | TTL of those records. `10s` to `24h`. |
| `ipv6_only_preferred` | off | Answers option 108 (RFC 8925) with this wait. At least `5m`, and at most 4294967295 seconds (the option is 32 bits). |
| `reserved_only` | `false` | Answers reserved devices only. Needs at least one reservation. |
| `ignore_client_id` | `false` | Keys leases on the MAC address only, for devices that change their client identifier between boots. |
| `block_random_macs` | `false` | Gives no dynamic lease to a locally administered (randomized) MAC address. |
| `offer_delay` | `0s` | Holds offers back, up to `2s`, so Sable can stand behind another DHCP server. |
| `conflict_probe` | `500ms` | How long to wait for a reply when checking that an address is free before offering it. `0s` turns probing off. Up to `2s`, and with `offer_delay` no more than `2.5s` in all, so the offer beats the client's first retransmission (RFC 2131 §4.1). |

`boot` sets what PXE clients need: `next_server` (siaddr and option 150),
`server_name` (option 66, up to 63 bytes), and the boot file sent in option 67
and the BOOTP `file` header (each up to 127 bytes). For mixed networks, set
optional overrides alongside `file`: `ipxe_file` matches clients that send the
`iPXE` user class (option 77, plain text or RFC 3004 length-prefixed) and may
be an HTTP URL; `uefi_file` matches x86/x64 UEFI clients (option 93
architectures 6, 7, and 9); `uefi_arm64_file` matches ARM64 UEFI clients
(architecture 11). Sable checks `ipxe_file` first, then option 93, and falls
back to `file`. An empty `boot` table is left out when saved. The same fields
are under **Advanced Options** in the scope dialog
([Network boot](guides/dhcp.md#network-boot)).

**Ranges** are inclusive pools of dynamic addresses inside the subnet, never
the network or broadcast address, and they can't overlap. An exclusion is the
gap between two ranges. In a cluster each range names the node that serves it;
every `node` must be a current member, and the primary refuses a range without
one, since every node would lease from it. A node leases only from its own
ranges, so two nodes that lose touch never hand out the same address. Size each
node's ranges to carry the whole network, so losing a node never empties a
pool. Every node answers a scope's reservations. The console's scope dialog
splits a cluster scope's range evenly across the nodes, and **Take Over DHCP
Ranges** on the Cluster page pins an offline node's ranges to the primary
([On a cluster](guides/dhcp.md#on-a-cluster)).

**Reservations** give one MAC address a fixed address inside the subnet. A scope
allows one reservation per MAC address, per address, and per name, and a name
belongs to one reservation across every scope that shares its `domain`. `name` is a
single DNS label; a named reservation always publishes its records.

**Other options** go in `options`, one per code. RFC 2132 options with a known
type take `value`, a list of strings in that type: addresses, a number, a
string, or `true` and `false`. Any other code takes `hex` instead. Codes that a
scope field or the server itself sets can't be set here: 1, 3, 6, 15, 42, 50 to
55, 57 to 59, 61, 66, 67, 81, 82, 108, 119, 121, and 150.

The **DHCP** page in the console lists the leases that hold an address and each
scope's reservations. **Reserve** on a lease keeps its address for that device,
and **Remove** ends the lease, so the device asks again when it next renews
(RFC 2131 §4.4.5). Reservations can be added, edited, and removed there too;
each change saves to `[dhcp]` like an edit to `sable.toml`.

The `[dhcp]` section replicates from a cluster's primary to every node. While
it's empty it's left out of the replicated configuration, so a node from before
DHCP keeps working. Upgrade every node before you add a scope: the primary
refuses to turn DHCP on while a member runs an older release than its own.
Every node records its leases and the cluster heartbeat shares them, so each
node holds every lease and the primary publishes every lease's name. Turn DHCP
off before creating or joining a cluster.

## Integrations: MCP server

Sable's MCP server at `/mcp` lets AI assistants read and change records, look
names up, and manage the allow and block lists over the Model Context Protocol.
It is off until you set it up from **Integrations → MCP Server**, which writes:

```toml
[mcp]
configured = true
enabled = true
```

**Pause** sets `enabled = false` and keeps `configured`; **Remove** clears both
and returns `tools` to the everyday groups.
While `enabled` is false, `/mcp` answers `404` to every request, including those
with a valid API token. Turning it on grants nothing by itself: each assistant still
needs an API token, and the token's groups decide what it may do. The setting
follows the cluster primary.

`group` names the API-only group the wizard's Access step created, so the
wizard shows it again instead of offering to make another.

`tools` lists the tools assistants are offered. It defaults to the everyday
tools; the setup wizard's **Tools** step writes it:

```toml
[mcp]
tools = ["list_zones", "list_records", "add_record", "set_records", "update_record",
  "delete_record", "check_domain", "allow_domain", "block_domain",
  "remove_domain_rule", "list_block_lists", "lookup", "purge_cache",
  "list_findings", "get_version", "get_stats", "get_dynamic_dns",
  "get_cluster_status"]
```

The rest start off: `create_zone`, `delete_zone`, `add_block_list`,
`remove_block_list`, `refresh_block_lists`, `block_device`, `unblock_device`,
`sync_dynamic_dns`, `search_queries`, and `search_server_logs`. See
[Let an AI assistant manage records](guides/mcp.md) for each tool's grant.

An empty list offers no tools. A token still needs each tool's grant.

See [Let an AI assistant manage records](guides/mcp.md).

## Blocking

```toml
[blocking]
enabled = true
domains = ["telemetry.example", "ads.example"]
allowed_domains = ["safe.ads.example"]
update_interval = "1d"
response_type = "nxdomain"
response_ttl = 30
custom_addresses = []
allow_txt_report = true

[[blocking.lists]]
name = "local-hosts"
path = "lists/hosts.txt"
format = "auto"

[[blocking.lists]]
name = "filters"
path = "/etc/sable/lists/filters.txt"
format = "adblock"

[[blocking.lists]]
name = "OISD Big"
url = "https://big.oisd.nl/"
format = "auto"
```

`response_type` sets the answer for a blocked name: `nxdomain` (the default),
`zero` for 0.0.0.0 and ::, or `custom` with `custom_addresses`. `response_ttl`
is the TTL, in seconds, of every blocked answer. An NXDOMAIN answer, and an
empty answer for a type the block addresses don't cover (such as AAAA when only
an IPv4 address is set), carries an SOA record in its authority section whose
TTL and minimum are `response_ttl`, so devices cache the negative answer for
that long instead of asking again straight away (RFC 2308 §3 and §5). With
`allow_txt_report`, a TXT lookup of a blocked name answers "blocked by Sable".

Relative list paths resolve from the directory containing `sable.toml`.
Supported formats are `auto`, `domains`, `hosts`, and `adblock`. Auto mode
accepts mixed domain, hosts-file, and Adblock host rules. An Adblock rule
counts only when it names a whole host (`||host^`, optionally followed by `|`
or `$important`); rules with paths, wildcards, regular expressions, other
modifiers, or cosmetic selectors are counted as unsupported and skipped.
`@@||host^` exceptions unblock the host and its subdomains on every list,
except for `$important` rules and `blocking.domains`. Unicode names normalize to
IDNA and all accepted names are deduplicated before the atomic policy swap.

Remote HTTP(S) subscriptions are cached under `data/blocklists` unless an
explicit path is supplied. Sable downloads every replacement before activating
any of them, recompiles the policy, and restores the previous files if
activation fails. The console supports curated and custom subscriptions,
manual refresh, and the configured automatic refresh interval.

### Rule sets

A rule set gives some devices a different blocking policy: their own choice of
block lists, apps and blocked and allowed domains of their own, or no blocking
at all.

```toml
[blocking]
# Devices without a rule set use these lists. Leave it out to use every list.
default_lists = ["OISD Big"]

[[blocking.rule_sets]]
name = "Kids"
lists = ["OISD Big", "filters"]
apps = ["tiktok"]
domains = ["coolmathgames.com"]
restricted_apps = ["google-search", "youtube"]

[[blocking.rule_sets]]
name = "Work"
lists = []
allowed_domains = ["*.tracker.example"]

[[blocking.rule_sets]]
name = "No Blocking"
off = true
lists = []

[[clients]]
name = "Leo's Switch"
address = "192.0.2.20"
rule_set = "Kids"

[[clients]]
name = "Guest Wi-Fi"
address = "10.20.40.0/24"
rule_set = "Work"

[[clients]]
address = "10.0.0.0/8"
rule_set = "No Blocking"
```

A device joins a rule set through its [`[[clients]]`](#devices-and-insights) entry. When
several entries match an address, an exact address wins over a network and a
smaller network over a larger one. A rule set's `domains` and `allowed_domains`
win over the global ones, and `blocking.domains` and `blocking.allowed_domains`
apply in every rule set. `lists` names entries in `[[blocking.lists]]`; a list a
rule set leaves out doesn't block for its devices, and neither do that list's
`@@` exceptions. `Default` is reserved for devices without a rule set.

A device named by `mac` joins its rule set at every address Sable has tied to
that hardware address, from the neighbor table, UniFi, or a replica's lead.
An address follows whichever device used it last. A new address, such as a
fresh IPv6 privacy address, uses the default policy until Sable sees it, which
is usually within a minute. With [Insights](#devices-and-insights) off Sable
doesn't tie addresses to hardware, so only devices named by `address` are in a
rule set. An address named in `[[clients]]` wins over one Sable learned, and
both win over a network.

`apps` blocks every domain Sable knows an app uses, from the same catalog
Insights names apps by, as if each were one of the rule set's own `domains`, so
the rule set's `allowed_domains` still win. Each entry is an app's ID, such as
`youtube`, `tiktok`, `roblox`, or `chatgpt` (Fortnite is under `epic-games`). In
the console, open a rule set and use **Choose Apps** to pick them from a grid;
the IDs are in [`internal/insights/services/catalog.go`](../internal/insights/services/catalog.go).
An unknown ID fails validation.

`restricted_apps` lets the rule set's devices use an app only in its
restricted mode instead of blocking it: SafeSearch for `google-search`, `bing`,
and `duckduckgo`, and Restricted Mode for `youtube`, in the app and on the web.
Sable answers those apps' names with a CNAME to the provider's restricted server
(`forcesafesearch.google.com`, `strict.bing.com`, `safe.duckduckgo.com`, or
`restrict.youtube.com`) and that server's addresses, which is how each provider
documents enforcing it for a network. Other devices get the usual answer. An
app is in `apps` or `restricted_apps`, not both, and `google-search` can only be
restricted, since blocking `google.com` would take Gmail and Drive with it. A
rule set's own blocked domain still wins. Restrictions don't apply while the
rule set's blocking is off or blocking is paused. A browser using its own
encrypted DNS goes around Sable, and these with it. In the console, picked
search engines start on SafeSearch, and an app's row has a menu to switch
between Blocked and its restricted mode.

A rule set with `off = true` turns blocking off for its devices: no block list
or blocked domain applies to them. It keeps its `lists` and domains for when
`off` is removed. In the console, open a rule set on **Blocked → Rule Sets** to
add or remove its devices, addresses, and networks.

A schedule turns blocking on for a rule set's devices at set times each week,
such as a bedtime:

```toml
[[blocking.rule_sets]]
name = "Kids"
lists = ["OISD Big"]

[[blocking.rule_sets.schedules]]
name = "Bedtime"
days = ["sun", "mon", "tue", "wed", "thu"]
start = "21:00"
end = "07:00"
time_zone = "America/New_York"
block = "everything"

[[blocking.rule_sets.schedules]]
name = "Homework"
days = ["mon", "tue", "wed", "thu", "fri"]
start = "15:30"
end = "17:30"
time_zone = "America/New_York"
block = "apps"
apps = ["youtube", "roblox"]
```

A schedule follows the `[[blocking.rule_sets]]` entry it belongs to. It starts
at `start` on each of its `days` and ends at `end`, using a 24-hour clock; an
`end` before `start` ends the next morning, so the Bedtime above runs from
Sunday night to Friday morning. Times are read in `time_zone`, an IANA name,
so a schedule keeps its hours across daylight saving time. A schedule saved
from the console takes the time zone the console shows, which Settings names.
`block =
"everything"` blocks everything but the rule set's and the global allowed
domains, the way a hold does, even while blocking is paused or the rule set's
blocking is off. `block = "apps"` blocks its `apps` like the rule set's own
`apps`, only while the schedule is on.

Each schedule's row in the rule set's panel changes just its current or next
window. While it's on, **Delay 30 Minutes** gives 30 more minutes before it
blocks again and **End Now** stops it until the window would have ended. When
it starts within a day, **Skip** passes over that window and **Delay 30
Minutes** starts it 30 minutes late. **Resume** undoes any of these. Sable
saves the change as `off_until`, a time before which the schedule stays off,
and `off_kind`, which says what has it off: `skipped`, `delayed` or `ended`
(**End Now** outside a window has nothing to end, so it's saved as `skipped`).
The row's badge says the same: Skipped, Delayed or Ended early.

```toml
[[blocking.rule_sets.schedules]]
name = "Bedtime"
# ...
off_until = 2026-10-10T07:00:00-04:00
off_kind = "ended"
```

Once `off_until` passes it means nothing, and the schedule runs on its days and
times again; the next override in that rule set removes both. An `off_until`
saved without `off_kind`, by an older release, still keeps the schedule off
and shows as Paused. Overrides replicate to every node and show in the Change
Center. The MCP tool `list_schedules` reports each schedule, its `state`
(`outside`, `on`, `skipped`, `delayed`, `ended`, or `overridden` for an
override of no saved kind) and when it next starts or ends, and `override_schedule`,
off until added to `[mcp] tools`, does what the row's buttons do.

The query log's explanation names the rule set a device used, and when a
rule set's own domain, app, or schedule blocked a query, it names that rule
set, the app, and the schedule. **Check a Domain** on the Blocking page, and MCP's `check_domain` with
its `device` argument, give the answer for one device once any devices are in
rule sets.

The old `blocking.bypass_clients` list moves into a rule set called
`No Blocking` with `off = true` the first time Sable loads it, one
`[[clients]]` entry per address or network, and the key is dropped on the next
save. An address that already had a rule set moves to `No Blocking`, since a
bypass used to win.

### Blocking everything for a device

A hold blocks everything for one device for a while, like a router's "pause
internet". The device still reaches its allowed domains, its rule set's and the
global ones, and the names Sable answers itself from its zones and host
overrides. Every other query gets the usual blocked answer.

```toml
[[blocking.holds]]
mac = "da:a1:19:00:00:01"
until = 2026-10-08T20:00:00-04:00

[[blocking.holds]]
address = "192.0.2.20"   # no until: held until the hold is removed
```

A hold names its device the way a [`[[clients]]`](#devices-and-insights) entry
does, by `mac` or by `address`, which can be a network. A hold by `mac` follows
the device to every address Sable has tied to it, so it needs Insights on. A
hold wins over the device's rule set, even one with blocking off, and it keeps
blocking while blocking is paused; with blocking turned off it does nothing.
Once `until` passes the hold stops applying, and the next hold change removes
it. Holds replicate to every node and each change shows in the Change Center.

The MCP tools `block_device` and `unblock_device` set and end holds; both are
off until added to `[mcp] tools`. DNS blocking isn't a firewall: a device that
uses another DNS server, DNS over HTTPS in its browser, or a VPN gets past a
hold.

### Block-list health and retry backoff

Sable tracks each remote subscription independently: last attempt, last
success, last error, consecutive failures, downloaded size, and the next retry
deadline. A source that fails to download does not abort the refresh. Its
cached copy stays active, every other list still updates, and the failing
source is retried on an exponential backoff that starts at 5 minutes, doubles
per consecutive failure, and caps at 6 hours. A source that has never
downloaded successfully has no cache to fall back on, so it does abort the
refresh instead of compiling an incomplete policy.

The scheduler wakes at whichever comes first, the configured
`update_interval` or the earliest pending retry, so a source that recovers is
picked up without waiting for the full interval. Pressing **Update Block
Lists** in the console clears every pending backoff and retries all sources
immediately.

The console marks a failing list inline and shows the failing count on the
block-list card. Every unhealthy source is also logged with its consecutive
failure count and retry deadline, and exported to Prometheus as
`sable_block_list_source_healthy`,
`sable_block_list_source_consecutive_failures`,
`sable_block_list_source_downloads_total`,
`sable_block_list_source_failures_total`, and
`sable_block_list_source_last_success_timestamp_seconds`, each labelled with
`list` and `url`, plus the `sable_block_list_sources_degraded` total.

Allowed domains override matching block-list and custom rules. Response types are
`nxdomain`, `zero` (0.0.0.0 and ::), and `custom`; `response_ttl` applies to
address and optional TXT blocking-report answers. Console pause/resume is an
in-memory operational control and intentionally resets when Sable restarts.

Sable watches configured list files. A write, replacement, or rename triggers
the same transactional reload used for TOML changes. A missing file, malformed
configuration, or unavailable replacement listener leaves the last-known-good
runtime active.

## Query logging

```toml
[query_log]
enabled = true
buffer_size = 8192
batch_size = 256
flush_interval = "250ms"
retention = "30d"
```

Retention defaults to 30 days. Enablement and retention hot-reload. A shorter
retention triggers an immediate prune. Buffer, batch, and flush changes require
a controlled restart because they define the shape and cadence of the
asynchronous worker.
When the queue is saturated, Sable drops telemetry and increments an exposed
counter instead of blocking DNS requests.

Each persisted event includes the bounded decision metadata behind the answer:
blocking-policy outcome and matched suffix, cache hit/miss/stale state, resolver
path, conditional route, and DNSSEC result. The Logs page exposes that detail in
an expandable row and can turn a queried domain into an allowed or blocked rule
when the signed-in operator has permission.

Deep history uses cursor navigation rather than an ever-growing SQL offset. The
writer also updates per-minute rollups for clients, domains, blocked domains,
record types, response sources, and response codes in the same database
transaction as the raw events. Dashboard rankings therefore count the exact
selected time range even when it spans far more rows than one log page. Raw
event retention and rollup retention follow query-log retention together.

The search box on the Logs page, and the Domain and Client filters, find text
anywhere in a domain, client address, or answer. A search index makes that
quick on a large log, so a search no longer reads every row. Searches shorter
than 3 characters still do. On SQLite the index is about as large as the query
log table itself; a million queries take roughly 350 MB of index. The upgrade
that adds it indexes the log already stored in the background, newest first,
and searches read every row until that finishes. On PostgreSQL Sable builds
`pg_trgm` trigram indexes once, without locking the log. If the extension
can't be enabled, Sable logs a warning and searches read every row, as before.

## Devices and Insights

```toml
[insights]
enabled = true

[[clients]]
name = "Front door"
mac = "34:3e:a4:33:0c:c6"
type = "doorbell"

```

Each `[[clients]]` entry is what an operator told Sable about one device,
matched by `mac` when the device has a hardware address or by `address`, which
takes an IP address or a CIDR network. `name` replaces every name Sable
discovers, and `type` replaces Sable's guess of what the device is. Either may
be set alone. The Insights device drawer writes both, so most people never edit
these by hand. Valid types are `phone`, `tablet`, `computer`, `server`, `tv`,
`streaming-player`, `smart-speaker`, `speaker`, `camera`, `doorbell`,
`game-console`, `printer`, `storage`, `network`, `thermostat`, `lighting`,
`smart-plug`, `smart-home`, `watch`, and `ups`. `rule_set` puts the device in
a [blocking rule set](#rule-sets). Replicas follow the primary's devices.

`[insights] enabled` turns Insights on, which is the default. Set it to `false`
to stop Sable recording which devices it sees and what hardware they are, stop
it looking for findings, and hide Insights. Turning it off keeps what Insights
already collected; **Settings > General** also offers to delete it. See [Turn
Insights off](guides/insights.md#turn-insights-off). Replicas follow the
primary.

Insights findings worth a look are sent as alerts; see [Alerts](#alerts).

```toml
[insights.findings.went_quiet]
mode = "alert"
minimum_daily_lookups = 50

[insights.findings.traffic_spike]
mode = "show"
factor = 3.0
minimum_lookups = 500

[insights.findings.check_in]
mode = "off"
```

`[insights.findings]` has a table for each kind of finding, named for the kind
without its area: `went_quiet` is `devices.went-quiet`, the `kind` webhooks
see. `mode` is `"alert"` to show findings of that kind in Insights and send
each new one as an alert, `"show"` to show them without alerting, or `"off"` to
stop Insights looking for them at all. By default every kind that is news
alerts, and the three that describe block list coverage and the one that says
a network sends lookups through its gateway are only shown. Those four are
never news, so they take `"show"` or `"off"`. A limit left out, or
set to 0, keeps its default, so a table only needs what it changes. Insights
Settings, opened from **Settings** at the top of Insights, sets all of this, so
most people never edit it by hand. A kind set to alert is sent only while
`[alerts.send]` has `insights = true` and a destination takes Insights alerts.

| Table | Finding | Limits: default, range |
| --- | --- | --- |
| `new_device` | New device on the network | None |
| `went_quiet` | Went quiet | `minimum_daily_lookups`: lookups a day it averaged over the week before; 50, 1 to 100,000. The day of silence is fixed. |
| `traffic_spike` | Unusually busy | `factor`: times its daily average; 3.0, 1.5 to 100. `minimum_lookups`: lookups in the day; 500, 1 to 1,000,000. |
| `new_destinations` | Talking to new places | `minimum_new_domains`: domains first queried in the selected period; 20, 1 to 10,000. |
| `new_app` | Started using a new app | None |
| `remote_access` | Remote access in use | None. Reported for each device and tool, new or not, until marked normal. |
| `unusual_hours` | Active at an unusual hour | `minimum_lookups`: lookups in an hour it had not used for two weeks; 30, 1 to 100,000. |
| `check_in` | Checks in on a schedule | `longest_interval`: most time between lookups; `"2h"`, 2 minutes to 2 hours. `shortest_span`: least time it keeps the schedule up; `"12h"`, 1 to 23 hours. |
| `appliance_new_domains` | Appliance talking somewhere new | `minimum_new_domains`: domains it never used, in one day; 3, 1 to 1,000. |
| `not_using_sable` | Not using Sable | `hours`: how long UniFi must show a device online and busy with no lookup; 24, 1 to 168. |
| `network_other_dns` | Network hands out other DNS | None |
| `network_via_gateway` | Network sends lookups through the gateway | None. `"show"` or `"off"`. |
| `lookups_refused` | Lookups refused | None. The rule is fixed: at least 10 refused lookups across at least 2 hours of the last day. |
| `update_failing` | Block list updates are failing | `missed_updates`: update intervals without a download; 2, 1 to 100. |
| `past_block` | Possible past blocking issue | None |
| `list_unreadable` | Block list left out of the comparison | None. `"show"` or `"off"`. |
| `low_unique_coverage` | Little unique coverage | None. `"show"` or `"off"`. |
| `unique_coverage` | Meaningful unique coverage | None. `"show"` or `"off"`. |

A kind that is off costs nothing: Insights skips the reads only it needs, and it
never keeps another kind from reporting the same device. Changes reach the page
the next time it loads and alerts on their next round.

## Alerts

```toml
[alerts]
paused = false

[alerts.send]
insights = true
cluster = true
updates = true
integrations = true
backups = "failures"
server = true
sign_ins = false
watches = true

[alerts.sign_ins]
after = 5
within = "10m"

[[alerts.destinations]]
id = "phone"
name = "Phone"
format = "pushover"
sends = ["cluster", "sign_ins"]

[[alerts.destinations]]
id = "chat"
name = "Home Slack"
format = "slack"

[[alerts.watches]]
id = "kids-games"
name = "Kids' games"
domains = ["roblox.com", "discord.com"]
devices = ["mac:aa:bb:cc:dd:ee:ff", "10.0.7.0/24"]
result = "any"
quiet = "1h"
enabled = true
```

Sable sends each new alert once to every destination that wants its type, and
skips any Insights finding an operator dismissed, snoozed, or marked normal.
Settings > Alerts sets all of this up, so most people never edit it by hand.

Each `[alerts.send]` switch covers one alert type. `insights` is findings worth a
look. `cluster` is a node going down and coming back, and update rollouts.
`updates` is a new Sable release. `integrations` is UniFi sync and dynamic DNS.
`backups` is `"failures"` (the default), `"all"` to hear about every finished
backup too, or `"off"`. `server` is certificate renewals, secondary zones, and
DNSSEC keys. `sign_ins` is off by default; `[alerts.sign_ins]` sends one alert
when `after` sign-ins fail on one node within `within`. `watches` is a device
looking up a domain in one of the `[[alerts.watches]]`. Problems, such as a
node down or a failed backup, go out at high priority on ntfy, Pushover, and
browsers.

Each `[[alerts.destinations]]` entry is one place alerts go. `id` names it for
good: its record of what was sent and its secrets hang on it, so renaming it
changes only `name`. `sends` limits it to some alert types; leave it out to send
everything. The `json` format (the default) posts an object with the alert's
type as `group`, its kind, priority, subject, summary, and reasons, plus
`text` and `content` fields that Slack and Discord show as the message.
Insights alerts keep `"event": "insight"`; other alerts name their type in
`group`. The `text` format posts the summary as plain text with a `Title`
header, which suits ntfy. The `slack`
format posts a Slack incoming-webhook card with a colored bar, the alert's
reasons, and a button to the console; the `discord` format posts a Discord
webhook embed colored by tone that mentions no one. Both fail unless Slack or
Discord itself answers, which catches a mistyped URL. The `browser` format needs
no `url`: it pushes each alert to the browsers that turned alerts on, through
their own push services, signed with a key Sable makes the first time a browser
asks and keeps sealed in its secret vault. Only one destination can push to
browsers. The `pushover` format posts Pushover's message form to
`https://api.pushover.net/1/messages.json` and fails when Pushover does not
accept it. Any server can answer a request with success, including a parked
domain behind a typo, so `ntfy_receipt = true` only counts a send when ntfy
answers with the ID of the message it published; it applies only with
`format = "text"`.

A destination's `url`, `pushover_token`, `pushover_user`, and `headers` are
secrets, since a webhook URL usually carries a token. Sable keeps them in its
encrypted vault, not in `sable.toml`. Any written in the file, by hand or by an
older release's `[insights.webhook]`, move to the vault the next time Sable
starts, and the file is written back without them. Only the `json` and `text`
formats send headers, such as `Authorization` for a protected ntfy topic; Sable
sets `Host`, `Content-Length`, `Transfer-Encoding`, and `Connection` itself.

Each `[[alerts.watches]]` entry alerts when a device looks up one of its
`domains` or a name under one. `devices` limits it to Insights devices
(`mac:` or `ip:` keys, as Insights names them), addresses, or networks; leave
it out to watch every device. With `[insights] enabled = false` Sable records
no hardware, so only addresses and networks match. `result` is `"any"` (the default), `"allowed"`,
or `"blocked"`. After an alert, the same device stays quiet for that watch for
`quiet`, from 1 minute to 24 hours and an hour by default. `enabled = false`
keeps a watch without alerting. `id` names it in its alerts, so renaming it
changes only `name`. Sable keeps up to 50 watches of up to 100 domains and 50
devices each. Every node reads its own query log for watched names once a
minute, so watches need `[query_log]` on; a replica hands what it saw to the
lead in its heartbeat, and the lead sends one alert per watch and device.

When a destination is added, Sable takes stock of what it already knows without
sending it, so a new destination never gets old news. `paused = true` stops
sending but keeps every destination; alerts that turn up while paused, or of a
type that is switched off, are not sent later. A destination that fails keeps
its alerts for the next try without holding up the others. In a cluster the
lead node sends alerts, and a replica sends one only when the lead stops
answering; see [Alerts in a cluster](clustering.md#alerts-in-a-cluster).

## Server logging

```toml
[server_log]
enabled = true
level = "info"
buffer_size = 4096
batch_size = 128
flush_interval = "1s"
retention = "60d"
```

The console's runtime log is held in a ring buffer that starts empty on every
boot, so without this the record of what happened before a restart or an upgrade
is gone exactly when it is wanted. Enabling it writes the same entries to the
configured database, and the Logs page pages through that history rather than
the buffer.

Retention defaults to 60 days. Runtime logs are a tiny fraction of query-log
volume, which is why they are kept far longer. `level` accepts `debug`, `info`,
`warn`, or `error` and applies to both persisted history and stderr.

Enablement, level, and retention hot-reload; a shorter retention triggers an
immediate prune. Buffer, batch, and flush changes require a controlled restart.
A saturated queue drops entries and counts them rather than blocking whichever
goroutine happened to log.

Entries also keep going to stderr, so `journalctl -u sable` and `docker logs`
remain the place to look when the database itself is the thing that failed. The
worker deliberately reports its own write failures there and never back through
the buffer it drains.

## Dashboard statistics

```toml
[statistics]
retention = "1y"
```

Query counters are written to the configured database as one bucket per minute,
so the dashboard chart keeps its hour, day, week, month, and year ranges across
restarts, and the stat cards keep counting instead of returning to zero. Buckets
older than the configured retention are pruned hourly; changing retention
hot-reloads and schedules an immediate sweep. The default is one fixed year,
or 365 days. Lifetime
totals are stored separately and survive pruning. Downtime is drawn as a gap
rather than being smoothed over.

The range picker drives the top-client, top-domain, top-blocked, query-type,
response-source, and response-code panels as well as the chart. Following a
ranked value to the query log preserves the same start/end window and exact
match. The selected chart range, including custom bounds, is stored in a browser
cookie and restored when the dashboard is loaded again. Operators may choose
whether the headline metric cards show lifetime totals or the active chart
range; that preference is also stored in a browser cookie.
Short ranges refresh live, while wider database aggregations run only when the
operator selects them.

The Logging settings panel controls this retention alongside query and server
log settings. The `sable_*` Prometheus counters continue to report this process
only, which is what scrapers expect from a counter.

## Scheduled local backups

```toml
[backup]
enabled = false
directory = "data/backups"
interval = "1d"
run_at = "02:00"
retention_count = 7
```

When enabled, Sable creates a complete encrypted backup immediately and then
repeats at `interval`, anchored to `run_at` in the node's local timezone. For
example, `interval = "6h"` and `run_at = "02:00"` runs at 02:00, 08:00, 14:00,
and 20:00. The minimum interval is one hour. Relative directories resolve from
the directory containing `sable.toml`; the default is `data/backups`.

The archive passphrase is configured in **Settings → Backup** and stored in the
node's encrypted secret vault, never in TOML. The schedule cannot be enabled
until a passphrase has been stored. While enabled, Sable enforces retention at
startup, after policy changes, and after each successful atomic archive write.
It keeps the newest `retention_count` scheduled archives belonging to this node
and purges older ones. Invalid files, manually named archives, and scheduled
archives from another node are never removed by rotation.

The same panel lists every valid `.sablebackup` file in the configured local
directory and provides Download, Restore, and confirmed Delete actions for
each. **Backup Now** uses the
vaulted schedule passphrase when one exists; its adjacent menu can create a
manual archive with a different one-off passphrase. Manual archives are not
purged by scheduled rotation. A scheduled archive can be staged for restore
with its vaulted passphrase; after rotating the passphrase, enter the older
value in the restore dialog for an old archive. As with uploaded restores, the
active deployment is not replaced until the controlled restart offered by the
console.

## Reload controls

```toml
[config]
watch = true
debounce = "250ms"
```

The console provides policy-reload and cache-purge controls. The equivalent API
endpoints are `POST /api/v1/blocking/reload` and
`POST /api/v1/cache/purge`. `GET /api/v1/policy` reports the active policy,
source compiler statistics, cache entries, and configuration revision.

## Console security

```toml
[security]
enabled = true
passkeys_disabled = false
secure_cookies = false
session_ttl = "12h"
api_token_ttl = "3mo"
secret_key_file = "data/sable.key"
```

Native passkeys work on standalone servers and clusters alongside passwords and
OIDC. Enroll in **Profile → Account → Passkeys**, then choose **Sign in with a
passkey**. Use an HTTPS DNS hostname, or localhost for development. Unsupported
browsers and insecure connections hide enrollment and sign-in controls.

The Password header lets you disable password sign-in after enrollment and
restore the saved password without resetting it. Setting a new password also
revokes browser sessions.

**Settings → Web → Enable passkeys** defaults on. Click **Save Settings** to apply
changes without restarting; this setting replicates in clusters. Disabling
preserves saved keys and blocks authentication and enrollment. The form checks
that active accounts have another sign-in method. Verify alternate access
before setting `security.passkeys_disabled = true` directly in TOML.

See [Sign in with passkeys](guides/passkeys.md) for hostnames, proxies, failover,
and recovery.

Security is enabled by default. On the first start, all console routes redirect
to `/setup` until the initial administrator is created. Passwords use Argon2id
with a unique random salt and the OWASP minimum 19 MiB, two-pass profile. Sable
stores only hashes of opaque session IDs and API tokens. Sessions expire after
`session_ttl`. `api_token_ttl` is the default for new API tokens; the creation
dialog can override it with a shorter or longer lifetime, or select **Never**.
Non-expiring tokens remain valid until explicitly revoked. Token secrets are
displayed only once when created.

The embedded console uses `HttpOnly`, `SameSite=Strict` session cookies and a
per-session CSRF token for every mutation. Whether security is on or off, a
browser request that changes something is refused with 403 when the browser
reports that another site started it (`Sec-Fetch-Site`, or an `Origin` that
doesn't match the host). API clients that send neither header are unaffected.
Login attempts are throttled by
username and source address, and concurrent password hashing is bounded to
protect resolver memory. Setup, login, logout, failed login, and token creation
produce persistent audit events. A failed password sign-in records the username
it tried, lowercased, when that is a well-formed username; anything else, such
as a password typed into the username field, is recorded only as a malformed
username. The password is never recorded. A sign-in refused after too many
failures records one `auth.login.locked` event per lockout. With `sign_ins`
switched on under [`[alerts.send]`](#alerts), each burst of failed sign-ins on
a node sends one alert.

The Administration page stores users, groups, permission grants, active
sessions, and API-token metadata in the selected SQLite or PostgreSQL backend.
Sable ships Administrator, API Administrator, DNS Administrator, Operator, and Auditor groups. API Administrator grants full API access without granting Web UI access.
Custom groups assign Web UI and API permissions independently. Zone permissions
can cover every zone or selected zones; selected grants reference immutable zone
IDs, so renaming display data cannot broaden access. The initial user receives
Administrator. The `updates.read` permission exposes the release check on the
About page and `updates.apply` allows the console to install a release and
restart Sable; only Administrator holds `updates.apply` by default. Changing
automatic update checks under Settings → General requires `settings.write`
and applies only to that node, including on a replica. The
`backup.create` permission allows downloading a whole-deployment backup and
`backup.restore` allows applying one; because a backup carries password hashes,
API token hashes, and the key that opens every DNSSEC private key, neither is
implied by `settings.write`, and only Administrator and API Administrator hold
them by default. See the [backup guide](backup.md). Sable
refuses any group, status, or deletion change that would
leave no active administrator.

`users.write` manages accounts and groups within the holder's own access. A
holder can't grant a permission, surface, or zone they don't hold themselves,
whether by editing a group, making one, or putting someone in it. They also
can't manage an account or group that has access they lack: no password reset,
group change, profile edit, disable, delete, or token for it. Only someone with
every grant, such as an Administrator, can manage administrators. Disabling an account or resetting its password
revokes its active sessions.

API tokens do not carry independent scope strings. A token selects one or more
groups already assigned to its owner and receives only those groups' API grants.
Users with `users.write` may create a token for another active user; other users
may create tokens only for themselves.
The token-group join is intersected with the owner's current memberships during
authentication, so removing group membership immediately removes access from
existing tokens without rotating their secrets.

User identities whose assigned groups have no Web UI grants are API-only. They
do not require a password and cannot create a console session. Assigning any
Web-capable group requires setting a password; removing all Web grants makes
existing console sessions invalid while leaving group-authorized API tokens
unchanged.

The Settings page distinguishes cluster-scoped runtime configuration from
node-local bootstrap configuration. Runtime changes use the same validated,
atomic TOML transaction as file hot reload and advance the configuration
revision only after activation succeeds. The web/database listener and security
bootstrap values remain restart-required and read-only in the console.

The default console binds to loopback, where `secure_cookies = false` permits
local HTTP development. Set `secure_cookies = true` when publishing the console
through an HTTPS reverse proxy. Sable rejects a non-loopback administrative
listener unless secure cookies are enabled. Disabling security is intended only
for isolated development systems.

`secret_key_file` holds a randomly generated 256-bit key with owner-only file
permissions. DNSSEC private keys, TSIG shared secrets, and provider credentials
are encrypted with AES-256-GCM before being written to SQLite or PostgreSQL.
Back up this file separately: encrypted secrets cannot be recovered from the
database alone.

The health endpoint remains public for process checks. Other `/api/*` endpoints
and `/metrics` require an authenticated console session or a bearer token whose
selected groups grant the required API permission. Tokens can be created from
the API-token panel in the console.

## Single sign-on

Configuring, testing, pausing, or removing the identity provider requires
`users.write`, because the provider can grant administrative roles.
`settings.read` allows viewing its status; `settings.write` alone does not
allow changing the sign-in trust or role mappings.

Sable can hand the console's sign-in over to an OpenID Connect provider, so
people use the account they already have and losing access at the provider
means losing access here. Group membership at the provider decides which Sable
roles they get.

Set it up from **Integrations → Single Sign-On** in the console. The wizard
contacts the issuer before asking for anything else, so an unreachable host or
a document answering for a different issuer is caught immediately rather than
at somebody's first attempted sign-in. What lands in `sable.toml` looks like
this:

```toml
[oidc]
enabled = true
display_name = "Pocket ID"
issuer = "https://id.example.com"
client_id = "sable"
# Optional. Empty means this node derives its own callback from the address it
# advertises, which is what keeps the section identical across a cluster.
redirect_url = ""
scopes = ["openid", "profile", "email", "groups"]
username_claim = "preferred_username"
email_claim = "email"
groups_claim = "groups"
picture_claim = "picture"
sync_avatar = true
fetch_userinfo = false
provision = true
link_by_verified_email = true
sync_roles = true
default_roles = ["Auditor"]
rp_initiated_logout = false
discovery_interval = "1h"
clock_skew = "1m"

[[oidc.role_mappings]]
group = "dns-admins"
role = "Administrator"

[[oidc.role_mappings]]
group = "noc"
role = "Operator"
```

The client secret never appears here. It is encrypted in the node's secret
vault the moment the wizard's first step succeeds, the same way TSIG secrets
and ACME provider credentials are handled.

**Nobody loses their password.** Enabling single sign-on adds a button to the
sign-in page; it takes nothing away. Moving an account to SSO only is a
per-account switch under **Administration → the user → Sign-In**, so people opt
in one at a time. Sable refuses to leave the deployment without at least one
administrator who can still sign in with a password or passkey, because single sign-on
depends on a service Sable does not run: if the provider is unreachable, its
certificate expires, or a group claim changes shape, that administrator is how
you get in and fix it.

**Accounts are bound by subject, not by email.** The provider's `sub` claim is
the only identifier Sable treats as stable, because a username or an email
address at the provider can change and reusing one to identify people would
eventually hand somebody another person's account. With
`link_by_verified_email` on, a *first* sign-in may attach to an existing local
account whose email matches, but only when the provider asserts the address is
verified; from then on the subject is what identifies that person. Turn it off
if anyone can set their own email address at your provider without
verification.

**Provisioning is optional.** With `provision = true` an unknown person who
signs in successfully gets an account created on the spot, holding whatever
roles their groups map to. With it off, only people whose accounts already
exist and are linked can sign in. At least one of `provision` and
`link_by_verified_email` must be on, or nobody could ever sign in for the first
time.

**Role mapping is exact and additive.** `group` is compared to the groups claim
byte for byte, because the values are opaque identifiers at the provider and
case-folding them would silently merge two groups you meant to keep apart.
Everyone who signs in receives `default_roles`; each matching mapping adds its
role on top. With `sync_roles = true` the roles are reconciled on every
sign-in, but only within the set the mappings and defaults name — a per-zone
role you assigned by hand in the console is outside that set and survives
untouched. A reconciliation that would leave no active administrator is refused
and recorded in the audit log rather than applied, and the sign-in continues
with the roles already on the account.

**Profile pictures come along for the ride.** With `sync_avatar = true`, the
URL in `picture_claim` is downloaded at each sign-in and the image is stored in
Sable's database, where the console serves it as the account's avatar. It is
copied rather than linked on purpose: the console loads images only from its
own address, and pointing a page at the provider would tell the provider which
console pages an operator has open. Only PNG, JPEG, and GIF are kept, up to 256
KB and 4096 pixels a side, and the stored type comes from decoding the bytes
rather than from what the provider's header claimed. A picture that will not
download, will not decode, or is too big is logged and skipped, and whatever
avatar is already stored stays put — a sign-in never fails over an image. When
a provider stops sending a picture entirely, the stored one is removed. Turn
`sync_avatar` off and the console draws the account initial instead, which is
what it does for local accounts.

`groups_claim` is where providers differ most. Pocket ID, Authentik, and
Keycloak send group names as plain strings. Entra ID sends group object
identifiers unless the app registration is configured to emit names, so a
mapping there reads `group = "8c4f..."` rather than `group = "dns-admins"`.
When a provider only exposes group membership from its UserInfo endpoint rather
than in the ID token, set `fetch_userinfo = true`.

`clock_skew` forgives the difference between the provider's clock and this
server's when checking token expiry; it is capped at five minutes, because a
larger allowance widens the window an expired token stays usable.
`discovery_interval` is how long a fetched discovery document is trusted before
it is read again. Signing keys are cached by key identifier and refetched when
a token names one Sable has not seen, so a rotation is picked up without a
restart.

With `rp_initiated_logout = true`, signing out of Sable also sends the browser
to the provider to end the session there. It applies to everyone, including
people who signed in with a password, so leave it off unless the whole
deployment uses the provider.

### Connecting Pocket ID

1. In Pocket ID, create an OIDC client. Set its callback URL to exactly the
   address the wizard shows for **Redirect URL** — the value must match on both
   sides or the provider refuses the sign-in. In a cluster, add one callback per
   node to that same client; they differ only in the hostname.
2. Give the client the `groups` scope so group membership reaches Sable.
3. Copy the client ID and secret into the wizard's first step.
4. In the wizard's third step, map each Pocket ID group to a Sable role. The
   group name is the group's **friendly name** in Pocket ID.

Pocket ID authenticates with passkeys and has no passwords of its own, which is
one more reason the local administrator keeps theirs: if your passkey device is
lost, Sable's own sign-in is the way back in.

### Clusters and backups

The `[oidc]` section is cluster-scoped and replicates from the primary, client
secret included. Configure single sign-on once, on the primary.

`redirect_url` is the exception, because it is the one part that names a
particular node. Leave it empty and each node builds its own callback from the
address it advertises plus `/auth/oidc/callback`, so the section stays identical
everywhere. Set it only when a node is reached at some other hostname, such as
through a proxy terminating on a different name; an override is node-local and
is never replaced by the primary's. Either way, register every node's callback
with the provider against the same client.

Linked identities travel with their accounts in the authorization snapshot, so a
promoted replica knows which provider subject owns which account instead of
provisioning a duplicate for everyone on failover. The client secret is in the
vault, and so is covered by a whole-deployment backup along with the key that
opens it — see the [backup guide](backup.md).

## Cluster synchronization

Cluster membership and synchronized state are not stored in TOML. The
`[cluster]` table contains `data_dir`, `node_name`, `advertise_url`, and
`trust_anchor_file`. The optional trust-anchor file supplies private certificate
trust for enrollment; the wizard configures it when generating a cluster CA.
When absent, Sable can bundle an existing self-signed HTTPS server certificate. Multi-node operation requires an absolute HTTPS advertised URL
reachable and trusted by every node. Public certificate generation, manual
certificate import, and ACME renewal are configured in **Settings → Protocols**.
Use the cluster onboarding wizard for initial cluster trust setup and see the
[clustering guide](clustering.md) before replacing an existing cluster CA.

Enrollment tokens are created from the Cluster console or
`POST /api/v1/cluster/enrollment-tokens`. They expire after 15 minutes by
default, are stored only as SHA-256 digests, and are consumed on first use. A
new node joins as a replica and begins pulling signed generations from the
primary. Each generation carries a content-addressed snapshot of authoritative
zones, resolver/cache policy, TSIG keys, blocking policy, query-log enablement,
UniFi integration settings and controller credentials, single sign-on settings
and their client secret, alert settings with their destinations' secrets, the
browser push key and the browsers that turned alerts on, users, groups,
permission grants, and hashed API tokens. Token deletion is
replicated as revocation. Password and token secrets are never stored in plain
text, and replicated TSIG secrets, UniFi credentials, the single sign-on
client secret, alert destination secrets, and the push key are written into
the receiving node's own encrypted vault rather than its configuration file. Browser sessions, audit history, token usage timestamps, listener and
certificate configuration, database paths, security bootstrap, the single
sign-on callback override, update release channel, and cluster settings remain node-local. Replicas continue serving DNS if the primary is
unavailable, but reject control-plane and RFC 2136 writes. Manual promotion is
performed on the replica being promoted and requires confirmation that the
former primary is offline.

The Cluster page links each member's advertised console and makes that member
available as a DNS client preset. A node preset uses the advertised HTTPS URL's
`/dns-query` endpoint and the certificate authority pinned during enrollment,
so a private cluster CA works without disabling TLS verification. See the
[clustering guide](clustering.md) for initial setup, planned handoff, recovery
promotion, rolling updates, removal, and restore behavior.

## DNS client transports

The CLI and embedded console support `udp`, `tcp`, `tcp-tls`, `quic`, and
`doh`. A DoH server may be a complete HTTPS URL or `host:port`; the latter
expands to `https://host:port/dns-query`. A `quic` server is `host:port` and
defaults to the RFC 9250 port 853.

```sh
sable query --transport tcp-tls --server dns.example:853 example.com AAAA
sable query --transport quic --server dns.example:853 example.com AAAA
sable query --transport doh --server https://dns.example/dns-query example.com HTTPS
```

## Metrics

`GET /metrics` on the administrative listener exposes Prometheus text format.
It includes build identity, uptime, DNS query outcomes, local and authoritative
answers, zone count, cache hits/misses and occupancy, compiled policy sizes,
per-source block-list download health, and asynchronous query-log
queue/persistence health. `sable_dns_response_duration_seconds` is a Prometheus
histogram partitioned by the bounded `source`, `protocol`, `cache`, and `rcode`
labels; use it for end-to-end handler latency without introducing unbounded
domain or client labels. Cluster metrics expose aggregate membership/current
generation status plus connected, synchronized, and generation-lag gauges for
each enrolled node.

Process metrics use the Prometheus Go client's names, so the usual Go
process dashboards find them: `process_start_time_seconds`,
`process_cpu_seconds_total`, `process_max_fds` (Unix), and, on Linux only,
`process_resident_memory_bytes`, `process_virtual_memory_bytes`, and
`process_open_fds`. Go runtime metrics are `go_goroutines`, `go_threads`,
`go_sched_gomaxprocs_threads`, `go_gc_gomemlimit_bytes` (only when
`GOMEMLIMIT` is set), the `go_memstats_*` heap and system memory gauges, and
`go_gc_duration_seconds`, a summary of garbage-collection pauses with the
minimum, quartiles, and maximum of recent pauses. Reading them never pauses
DNS handling.

Assign `metrics.read` on the API surface to a group, create a token using that
group, and send it as `Authorization: Bearer sable_pat_...`. The
[operations guide](operations.md) includes health, log, metric, update, and
backup checks suitable for a production runbook.

## Glance DNS stats widget

Sable supports the [Glance DNS Stats widget](https://github.com/glanceapp/glance/blob/main/docs/configuration.md#dns-stats)
through a Technitium-compatible endpoint on its administrative listener:
`GET /api/dashboard/stats/get?token=...&type=LastDay`.

Create a Sable API token using a group with `metrics.read` on the API surface.
Add `logs.read` to include the five most frequently blocked domains. Configure
Glance with Sable's console URL and that token:

```yaml
- type: dns-stats
  title: Sable
  service: technitium
  url: https://dns.example.com
  token: ${SABLE_API_TOKEN}
```

The widget shows query totals, the blocked percentage, the compiled blocked
domain count, and 24 hourly graph values. Totals and graph values use the last
24 hours of retained statistics at minute precision, including the current
minute. Missing history is zero-filled. The blocked domain count combines
manual entries and block lists without double-counting. Top blocked domains
use retained query logs for the same window; this list is empty without
`logs.read` or an available query-log reader. Query-log retention and dropped
log events can make domain rankings incomplete even when counters are complete.

This compatibility endpoint implements only `type=LastDay`, which Glance
requests. Other or missing types return HTTP 400. It also accepts a bearer
token or console session. Query-string tokens are accepted only on this route;
use HTTPS and exclude its query string from reverse-proxy access logs. Invalid
tokens return HTTP 401, missing `metrics.read` returns HTTP 403, and unavailable
statistics return HTTP 503.

## Software updates

```toml
[updates]
pre_release = false
check_on_login = true
check_schedule = "hourly"
check_at = "09:00"
check_day = "monday"
restart_managed = false
```

These preferences are node-local. `check_on_login` controls release checks after
sign-in, and it is also consent to check in the background: while it is on, the
lead node, or a node on its own, asks GitHub on the schedule in
`check_schedule`, so an `updates` [alert](#alerts) about a newer release does
not wait for someone to sign in. `check_schedule` is `hourly`, the default,
`daily`, or `weekly`. Daily and weekly checks run at `check_at`, HH:MM in the
node's local timezone as for scheduled backups, and weekly ones on
`check_day`, such as `friday`. A node that has never found a release asks
right away. Sign-in checks share a six-hour cache so signing in cannot use up
GitHub's anonymous limit; scheduled checks keep to their schedule instead. The
alert lasts until the node runs that release, so it goes out once per release.
`check_on_login` never authorizes automatic installation. `pre_release` includes
prereleases in this node's checks. Changes to `restart_managed` take effect on
startup: set it only when a supervisor will restart Sable after it exits.
Installed systemd services are detected automatically. For Docker rolling
updates, retain a restart policy, opt into writable updates with
`SABLE_WEB_UPDATES=true`, and set `restart_managed = true` on every member.
See [the update guide](guides/updates.md) for permissions, release selection,
rollout prerequisites, and recovery.
