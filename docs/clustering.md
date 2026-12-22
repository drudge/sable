# Clustering Sable

Sable clusters use one writable primary and one or more read-only replicas.
Every member answers DNS from its own local runtime, so losing the primary does
not stop name resolution. Configuration, zone, authorization, integration, and
secret changes stop until an administrator performs a manual promotion.

Sable does not claim quorum-based or partition-safe automatic failover. A
recovery promotion is an operator decision, and the former primary must be
offline before it is made.

## Before enrollment

Prepare every node with:

- independent configuration, database, and cluster-state directories;
- a unique, stable node name;
- an absolute HTTPS `advertise_url` reachable by every other member;
- an HTTPS certificate whose names cover that advertised URL;
- one or more DNS service addresses that clients and operators can recognize;
- synchronized system time. Cluster heartbeats outside a 30-second clock window
  are rejected. A clock that steps back or forward inside that window doesn't
  interrupt synchronization. A node outside it stays up and keeps serving, but
  can't synchronize: both Cluster pages show it as **Clock out of step**, both
  logs name the clock, and its DHCP ranges can't be taken over until its clock
  is set. The primary counts such a node as up only when it answers a one-time
  challenge, so a replayed heartbeat can't make a stopped node look up. A
  replica older than the primary can't answer it and shows as offline, so
  update every node first.
- the primary's Sable version or a newer one. The primary refuses to enroll an
  older node and asks you to update it first; the enrollment token stays
  valid.

Do not share a SQLite database or `/var/lib/sable` between nodes. Replication
moves control-plane state; local databases, caches, logs, certificates, and
runtime files remain independent.

The cluster onboarding wizard can use an externally managed certificate,
request one through ACME, import a PEM key pair, or generate a private
self-signed identity. Enrollment pins the cluster and member certificate
authorities or an existing self-signed server certificate, so private trust is
supported without disabling TLS verification. A fresh self-signed installation
defaults to **Sable Private CA**; existing ACME and configured certificate setups
retain their source selection. Cluster trust does not make a certificate trusted
by browsers automatically.

**Sable Private CA** makes two certificate chains: an ECDSA one, and a
post-quantum ML-DSA-65 one beside it (`node-certificate-mldsa.pem` and
`node-private-key-mldsa.pem`). The trust anchor holds both CAs. Browsers,
phones and DNS clients always get the ECDSA certificate. A Sable node gets the
ML-DSA certificate only when its pinned anchor for that node already includes
the ML-DSA CA, so a node that hasn't learned the new anchor keeps verifying the
ECDSA one. Either way the connection's key exchange is the X25519MLKEM768
hybrid. ACME and imported certificates stay classical.

A cluster made before ML-DSA certificates has the ECDSA chain only. Once every
node runs a release with ML-DSA support, the primary's **Cluster** page offers
**Upgrade to Post-Quantum** in the **Post-Quantum Certificates** card. Each node
then adds the ML-DSA CA and certificate to its own Sable Private CA within a
minute, without a restart, and the card shows each node's state. The ECDSA
chain stays, so nothing changes for browsers. A node with an ACME or imported
certificate is left as it is. Don't downgrade a node below this release once
it is upgraded: older releases can't read the ML-DSA CA in its trust anchor.

## Create the primary

1. Open **Cluster → Initialize Primary**.
2. Configure the node name, cluster-state directory, advertised HTTPS URL, and
   certificate source. Initialization and reinitialization start at the Node
   step, even when saved settings exist. On **Save & Continue**, an existing
   private CA with **Sable Private CA** selected triggers **Replace cluster CA?**.
   **Cancel** saves nothing. **Replace CA & Continue** generates a new CA and
   certificate in a separate directory, retaining the previous files for recovery.
   This may break existing tokens and member trust; replicas may need to re-enroll.
   Choose **Restart & Continue** when prompted. It stops Sable cleanly; the native
   install's service manager restarts it and the browser resumes the final step.
   Manually launched processes need a supervisor or a manual relaunch.
3. Choose a stable cluster domain and review this node's prefilled DNS service
   addresses. Explicit listener addresses and nonstandard ports are preserved;
   wildcard listeners use matching local interface IPs. Edit the list to the
   addresses clients should actually use.
   The cluster domain identifies the deployment; it does not replace the
   member's advertised HTTPS URL.
4. Initialize the cluster and confirm that the local role is **Primary**.

Only the primary accepts cluster-scoped Settings changes, zone and policy
mutations, user/role/token changes, integration changes, and RFC 2136 updates.

## Enroll a replica

1. On the primary, create an enrollment token from the Cluster page. Tokens
   expire after 15 minutes, are stored only as SHA-256 digests, and are consumed
   by the first successful join.
2. On the new server, open **Cluster → Join Existing Cluster** and configure its
   node identity, advertised HTTPS URL, certificate source, and cluster-state
   directory. Restart if requested.
3. Enter the primary's advertised HTTPS URL, the enrollment token bundle, and
   the replica's DNS service addresses.
4. Wait until both nodes report **Online** and **In sync** at the same applied
   and current generation before relying on the replica.

When private trust is available, the enrollment bundle starts with
`sable-enroll-v1.` and includes the primary trust anchor. A short token carries
no private trust and requires the primary certificate to be otherwise trusted. The primary
records the joining member's identity and certificate authority, and later
synchronization uses those pinned authorities for member HTTPS connections.

## Retry a failed first enrollment

For an empty cluster whose first replica could not join:

1. Update both nodes to 1.3.4 or newer. Preserve an application backup first.
2. On the primary, **Delete Cluster** returns it to standalone mode and preserves
   DNS data. Do not use this procedure to dissolve a cluster with working replicas.
3. Open **Initialize Primary**, review Node and HTTPS settings, and select
   **Sable Private CA**. If a CA already exists, explicitly confirm replacement
   on **Save & Continue**. Previous CA and key files remain in their original
   directory; the configuration points to a new `replacement-*` subdirectory.
4. Click **Restart & Continue**, finish initialization, then create a new token.
5. Configure the replica's own HTTPS endpoint, complete any requested restart,
   and join with the primary URL and complete new token. Verify both nodes are
   **Online** and **In sync**.

A long token confirms that trust was bundled, not that it matches the certificate
currently served. If verification still fails, compare the served certificate
with the token's trust anchor rather than repeatedly regenerating certificates.
Certificate names must cover the advertised URL: a stable IP is fine, and a DNS
name must resolve from every member.

This onboarding flow is not an in-place CA migration for an initialized cluster.
Do not simply replace its private certificate with an unrelated CA or ACME
certificate in Settings: existing members retain their pinned trust. Retained
files are recovery material, not an automatic rollback or trust migration.

## What replication carries

Each generation is a signed, content-addressed application snapshot written to
the replica before its durable manifest advances.

Replicated state includes:

- authoritative zones, records, DNSSEC policy, and each signed zone's key state;
- resolver, cache, TSIG, blocking, and query-log runtime settings;
- devices (`[[clients]]`): their names, types, and blocking rule sets;
- Dynamic DNS settings and external provider credentials;
- UniFi and OPNsense settings, and the controller and firewall credentials;
- OpenID Connect settings, client secret, linked identities, and role mappings;
- alert settings, every destination with its URL, keys, and header values,
  the key browser pushes are signed with, and the browsers that turned alerts
  on;
- Insights settings: what each kind of finding does and the limits that make
  one;
- passkey availability (`security.passkeys_disabled`);
- users, roles, permission grants, password hashes, passkey public credentials, API-token hashes, and token
  revocations.

Node-local state includes:

- web, DNS, DoT, DoH, and DoQ listeners and certificate configuration;
- database paths, security bootstrap, cluster identity, and the advertised URL;
- the OpenID Connect callback override;
- update checks, installed binaries, and the `updates.pre_release` preference;
- browser sessions, audit history, token-use timestamps, query/server logs,
  dashboard history, and response caches;
- each node's record of which alerts it has sent.

Replicas validate and activate a complete candidate before recording the new
generation. A rejected candidate leaves the previous runtime and manifest
active.

Passkeys work across trusted node addresses under the same registrable domain.
Credentials replicate, but browser sessions and in-progress sign-in challenges
remain node-local. See [Sign in with passkeys](guides/passkeys.md#hostnames-and-cluster-failover)
for naming and failover examples.

## Monitoring and node queries

The Cluster page refreshes role, connectivity, applied/current generation,
generation lag, last contact, and last successful synchronization. It also
links to each advertised console.

![Cluster status showing member roles, generation lag, and synchronization health](assets/guide-screenshots/cluster-status.webp "Check role, generation lag, and last successful synchronization before maintenance. Sable 1.5.0 with demo data.")

The DNS client offers enrolled nodes as presets. A node preset queries
`/dns-query` on that member's advertised HTTPS endpoint and reuses the
certificate authority pinned during enrollment. If a preset fails while the
console link works, confirm that DoH is enabled on the advertised HTTPS listener
and that the URL hostname appears on the member certificate.

Prometheus exposes aggregate and per-node cluster gauges. The
[operations guide](operations.md) includes the metric names and routine health
checks.

## Alerts in a cluster

A cluster sends each alert once. Set up alerts on the primary in
**Settings → Alerts**, and turn on browser alerts there too. Every replica
gets the same settings, destinations, secrets, and browsers with the next
generation, so any node can send after a handoff. The node that leads sends
almost everything:

- **Node down** when a node has not checked in with the lead for five minutes,
  and **Node back up** when it checks in again. A node that is back within five
  minutes, such as one restarting for an update, alerts nothing. After the lead
  restarts or takes over, each node gets five minutes to check in before it can
  count as down.
- **Node clock out of step** when a node keeps checking in but its clock has
  been too far from the lead's for five minutes, so the lead can't accept what
  it sends and it has stopped syncing. **Node clock back in step** follows once
  the clocks agree again.
- **Rolling update started**, **finished**, **failed**, or **stopped**. A
  failed rollout names the release and, when one node was to blame, that node.
  Each stays news for a day, so a lead that restarts to finish a rollout still
  sends it.
- Whatever each replica sees in itself, such as a failed backup. Replicas hand
  these to the lead in their heartbeats, once a minute or as soon as they
  change. If a replica stops reporting, its alerts stop counting as news
  after three minutes.
- **Domain watches**. Each replica reads its own query log for watched names
  and hands the lookups to the lead in the same heartbeat. The lead weighs them
  with its own, so a device that asks two nodes alerts once, naming every node
  that saw it.

The lead cannot report that it stopped answering, so replicas watch it. When
the lead has been out of reach for five minutes, the replica with the lowest
node ID sends **Lead node not answering**, using its own copy of the
destinations, and **Lead node back up** when the lead answers again. A planned
handoff that gives the cluster a new lead within five minutes sends nothing.

Problems, such as a node or the lead down or a failed rollout, go out at high
priority. The `cluster` switch in **Settings → Alerts** turns all of these off
together; a replica's own alerts follow their own types.

Each node keeps its own record of which alerts it has sent, so the first round
after a replica becomes the lead only takes stock of what is news: the old lead
already sent it.

A replica hands its alerts only to a primary that says it takes them, and a
snapshot from an older primary leaves a newer replica's alert and Insights
settings as they are, so alerts keep working while a rolling update runs mixed
versions.

## Devices in a cluster

Each node's Insights reads its own query log, but the addresses Insights ties
to hardware come from the lead. The lead reads its host's neighbor table and
the UniFi controller or OPNsense firewall, and hands replicas what it learned: everything from the
last two weeks when a replica first synchronizes and again every 12 hours, and
the last 15 minutes' sightings once a minute. A replica in a container, or on
a network where it cannot see client hardware addresses, then names devices
and follows their rotating IPv6 addresses the way the lead does. A replica on
an older release ignores what it is handed.

Going the other way, each replica tells the lead every five minutes which
client addresses asked it something lately. That lets the lead's Insights tell
a device that only uses one node from a device that
[doesn't use Sable](guides/insights.md#devices-that-dont-use-sable) at all. The
lead holds that finding back until every replica has reported, so a replica on
an older release, which never reports, keeps it from appearing.

## DNSSEC and secondary zones in a cluster

The primary owns every signed zone's keys. It creates them, rolls them over,
and replicates their state to each replica, so every node publishes the same
DNSKEY set and matches the DS record at the parent. Replicas serve the
primary's signatures as they arrive, and re-sign with the same keys only when
those signatures near expiry and the primary hasn't refreshed them, which
happens when the primary is down. Start a key rollover or confirm a DS record
on the primary. A replica refuses both.

A replica never creates keys of its own. Until the primary's keys arrive, it
serves the records the primary signed as they are, or the zone unsigned if
there are none. A replica already signing with keys of its own from an earlier
release switches to the primary's keys once the primary runs this release.
Until then, the replica keeps its own keys.

Only the primary transfers secondary zones and tracks their SOA refresh and
expire timers. Replicas serve the copy that arrives in the snapshot, and a
promoted replica starts transferring on its own.

## Planned primary handoff

Use a planned handoff for maintenance when both nodes are healthy:

1. Confirm the target replica is online, fully synchronized, and running the
   intended version.
2. From the current primary's Cluster page, choose **Promote to Primary** on the
   target replica.
3. Wait for both nodes to show the new primary assignment and matching current
   generation.
4. Perform maintenance on the former primary, now a replica.

Sable keeps the recently demoted primary's synchronization endpoint available
so every member can converge on the handoff without an out-of-band push.

## Recovery promotion

Use recovery promotion only when the primary is unavailable:

1. Establish that the former primary is offline or isolated from clients and
   the management network. Do not rely on an unverified network partition.
2. On the replica being recovered, choose **Promote This Replica** and confirm
   the warning.
3. Verify DNS, the writable console, and the new primary assignment before
   admitting control-plane writes.
4. Do not return the former primary to service until it can reach the promoted
   node. Start it under observation and verify that it converges as a replica
   before directing clients or administrators back to it.

Sable does not merge independent writes from two primaries. If both nodes were
writable during a partition, stop and preserve both data directories before
choosing the authoritative state.

### Changes made just before the primary failed

A recovery promotion can lose about the last second of changes. The primary
confirms a change once it has saved it, before any replica has it, and
replicas pull new changes about once a second. Changes the primary confirmed
in that window before it failed are lost when you promote a replica, and the
former primary discards its copy when it comes back and steps down. Only
changes the promoted replica already had are kept: a change that reached
another replica but not the one you promote is lost when that replica follows
the new primary. If a change made just before the failure is missing on the
promoted primary, make it again there.

### When a former primary comes back

Every promotion starts a new primary term. A primary asks the other members
which primary they follow every 10 seconds. When a former primary, such as one
restored from a backup, finds a newer term on any member, it steps down: it
becomes a replica of the newer primary and takes that primary's data. Changes
made on the former primary after it was replaced are discarded, however many
there were.

A recovery promotion moves the SOA serial of every zone Sable publishes
forward by 100, and secondaries see the jump on their next refresh. The
former primary may have handed out serials for changes the promoted node never
received; the jump keeps those serials from being reused for different
content, and keeps the former primary's serials from going backward when it
steps down. Zones transferred from another primary keep that primary's serial.

Don't remove the former primary from the promoted node before it comes back.
A member that no longer lists it can't tell it to step down.

### Two primaries in one term

Two recovery promotions made at the same time, or made before Sable had
primary terms, leave two primaries in one term. Sable can't tell which one
holds the data you want, so it doesn't choose. Both Cluster pages show
**Two primaries**, and both nodes show **Also primary**. Decide which node's
data should win and choose **Keep This Node as Primary** on that node. It starts
a new term, and the other primary steps down within a few seconds.

Fencing needs both nodes on a release with primary terms. An older node
refuses the probe and isn't told to step down.

## Remove, leave, or delete

- **Remove Replica** runs on the primary. It revokes that member and removes it
  from future generations; it does not erase files on the removed server. It
  also replaces the cluster's shared status key, so the removed server can no
  longer sign as anyone. Every node signs its heartbeats with its own key as
  well, and once a member has a key on file nothing else speaks for it. A
  member still on a release before node keys can't be told apart from the
  removed server after a removal, so it has to join the cluster again. Upgrade
  every member before removing one when you can.

  Node keys are a pair: an Ed25519 key and a post-quantum ML-DSA-65 key derived
  from the same sealed seed. A heartbeat must carry valid signatures under both,
  so breaking one algorithm alone can't forge a member. A member that joined
  before ML-DSA keys keeps signing with Ed25519 alone until it upgrades; the
  primary records its ML-DSA key from the first heartbeat its Ed25519 key signs,
  and requires both from then on. A node that then goes back to an older
  release has to join the cluster again.
- **Leave Cluster** runs on a replica. It stops synchronization and keeps the
  node's current DNS data as a standalone deployment. Remove the stale member
  from the primary separately.
- **Delete Cluster** runs on the primary. The primary becomes standalone and
  enrolled replicas leave when they next synchronize.

Preserve a backup before dissolving a cluster whose state may be needed later.

## Rolling updates

Use **Cluster → Rolling Updates** on the primary to apply a reviewed release to
all nodes. Sable updates replicas one at a time, verifies their running version
and synchronization, then updates the primary last. See the
[update guide](guides/updates.md#roll-through-a-cluster) for requirements, failure
handling, and manual upgrades of nodes that do not yet support this feature.

### Manual rollout for older nodes or image-managed deployments

For a two-node deployment:

1. Create and export a backup from the primary.
2. Update the replica to an exact version.
3. Verify its DNS transports, console, and synchronization at the current
   generation.
4. Update the primary to the same version.
5. Confirm both member versions and run a node-specific DoH query against each.

Use `sudo sable update --version VERSION` for a pinned rollout. Cross-version
compatibility is not yet a published long-term contract, so keep a mixed-version
window short and do not combine an upgrade with a promotion unless recovery
requires it.

Web updates are a per-node install choice: opt in on every node, replicas
included, with `sudo sable install --enable-web-updates` (or
`SABLE_WEB_UPDATES=true` for the bootstrap or the container image). Joining a
cluster does not carry it over. For installations with web updates enabled, each node's About page can check,
install, and restart that node, including replicas. Its **Include pre-releases**
setting is saved locally and is not overwritten by replication.

## Backup and recovery

A whole-deployment backup includes the local member's manifest, trust anchor,
enrollment state, signing key, and content-addressed cluster snapshots. Back up
the primary for the authoritative control-plane state.

Each node seals its cluster snapshots and signing key with its own secret key
(`security.secret_key_file`), because the snapshot carries every replicated
secret. Restore the secret key file along with the cluster files, or the node
can't read them. A node that runs an older release after its snapshots were
sealed can't read them either: rejoin it instead of downgrading in place.

A replica restore is normally overwritten by the next primary generation, so
the console refuses it. Rebuild a replica by restoring the required node-local
material and enrolling it again, or simply enroll a fresh node. When restoring a
cluster that no longer exists, restore one node, start it in isolation, and use
**Delete Cluster** to return it to standalone operation before building new
membership.

See [backup and restore](backup.md) for archive contents, passphrase handling,
database overrides, and fresh-host recovery.

## Troubleshooting synchronization

| Symptom | Checks |
| --- | --- |
| Restart required | Complete the controlled restart before initializing or joining; the saved node identity is not active yet. |
| Token rejected | Create a new token. The previous token may have expired, been consumed, or been entered against the wrong primary URL. |
| Clock out of step | Set both clocks by NTP. The node synchronizes again within seconds once they agree within 30 seconds. |
| Node offline | Test the advertised HTTPS URL from the other node, verify its certificate names and issuer, check both clocks, then inspect `journalctl -u sable`. |
| Generation lag grows | Inspect the replica log for validation, disk, vault, or activation errors. The prior generation remains active until the whole candidate succeeds. |
| Writes are refused | Confirm the local role. Cluster-scoped and RFC 2136 writes belong on the primary; follow the primary link from the Cluster page. |
| DoH preset fails | Confirm `/dns-query` is enabled on the advertised HTTPS listener and that the advertised hostname matches the pinned member certificate. |
| Former primary reappears after recovery | It steps down once it reaches a member that follows the newer term. Keep it away from clients until it reports the replica role at the current generation. |
| Two primaries | Both nodes were promoted in the same term. Choose **Keep This Node as Primary** on the node whose data should win. |

For the persistence and trust model, see the [architecture](architecture.md).
For configuration fields and replicated boundaries, see the
[configuration guide](configuration.md#cluster-synchronization).
