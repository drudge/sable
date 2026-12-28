# Sync names from UniFi

Use the controller's reservations and connected clients to maintain A, AAAA, and PTR records. Map networks once; Sable updates only records marked as owned by the UniFi integration.

## Before you begin

Prepare the controller URL, its site, credentials accepted by that controller, and a DNS namespace for each network. Ensure Sable can verify the controller's HTTPS certificate. Prefer a trusted or explicitly pinned CA over disabling verification.

On a cluster, run setup on the primary. Replicas receive records through Sable replication; they do not each poll the controller.

## 1. Run the wizard

Open **Integrations → UniFi Host Sync** and connect to the controller. Select reservations, active clients, or both. When both describe one device, the reservation wins. A reservation for a device that isn't connected is skipped while another connected device holds its address, so a retired machine's name doesn't stick to whatever replaced it.

To use UniFi only so [Insights](insights.md#devices-that-dont-use-sable) can find devices that don't use Sable, check **Use UniFi to find devices, even if Sable doesn't publish their names** and select no network. The wizard skips the zones step and publishes nothing.

The wizard lists networks and previews the records before saving. Credentials go to Sable's encrypted vault, not TOML. Review skipped or normalized device names so you know what users will actually resolve.

## 2. Map networks to zones

Map each network to a zone and choose a hostname template. Mapping uses the controller's network identifier, so a display-name change does not silently move the zone.

If several networks share one zone, keep `{{network}}` in every mapping's template. This avoids devices with the same hostname on different VLANs repeatedly replacing each other's names. A typical template is `{{host}}.{{network}}.{{zone}}`.

Enable reverse DNS when appropriate. Sable derives the reverse zone from the network subnet and can provision missing Primary zones for the forward and reverse records.

A mapped zone can be a Primary zone or a Forwarder zone. A Forwarder zone answers the synced hosts itself and forwards every other name, so you can put client names under a domain that is served elsewhere. A secondary or stub zone is a copy of another server's data, so Sable skips it.

A device that drops out of the controller's client list keeps its records for 30 minutes, so a phone whose Wi-Fi naps doesn't lose its name and get it back on every sync. Its records go sooner if another device takes its address. If the controller lists a device without its IPv6 addresses, as it does for a reserved device that is away, the device keeps its IPv6 reverse records for up to 30 minutes after the controller last reported those addresses. A restart of Sable starts that clock over from what the controller lists. If the controller answers with an error or an incomplete reply, the sync fails and every record stays as it was.

When a sync or **Remove** changes a zone, Sable advances its SOA serial and sends NOTIFY to the zone's NOTIFY targets, so secondaries pick up the change without waiting for their refresh timer (RFC 1996).

Sable never publishes over a name you already answer with your own A, AAAA, CNAME, or FWD record. It skips that host and says so. A host skipped in its forward zone also gets no PTR record, so every PTR points to a name that resolves (RFC 1912 §2.1).

![UniFi integration showing per-network zone mappings, TTLs, reverse DNS, and synchronization totals](../assets/guide-screenshots/unifi.webp "Review each network's zone and Reverse setting, then compare the last synchronization counts with the changes you expected.")

## 3. Synchronize and verify

Save the reviewed mapping, use **Sync Now**, and check the result. Query a representative host's A or AAAA record and its PTR. Verify at least one device from each mapped network.

Records display a UniFi source badge and are read-only in the editor. Change the device name or address in the controller, or change the integration mapping. Hand-authored records in the same zone are not part of the synchronizer's ownership set.

## Keep it healthy

Check last successful synchronization, skipped entries, and connection errors. The status panel lists what the last sync skipped and why. With [alerts](../configuration.md#alerts) set up, three failed syncs in a row send an alert with the last error. On a promoted cluster node, the replicated configuration and credentials let synchronization resume; any local CA-file path must also exist there.

If many names unexpectedly change, pause the integration while reviewing the controller data and mapping. Do not bulk-delete hand-authored records as a cleanup shortcut. Use a backup or Change Center when restoring DNS data, then correct the upstream cause before resuming.

The [UniFi configuration reference](../configuration.md#integrations-unifi-host-synchronization) describes source selection, hostname normalization, TTL, and TLS settings.
