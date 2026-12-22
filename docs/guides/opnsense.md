# Sync names from OPNsense

Use an OPNsense firewall's static DHCP mappings and active leases to maintain A, AAAA, and PTR records, and to name devices in [Insights](insights.md). Map interfaces once; Sable updates only records marked as owned by the OPNsense integration.

## Before you begin

You need the firewall's URL, an API key and secret, and a DNS namespace for each interface. Sable reads leases from Dnsmasq, the default DHCP server since OPNsense 26.1, or from Kea. The ISC DHCP plugin isn't supported.

OPNsense grants API access by page, not by action, so there is no read-only key. Sable only ever sends `GET` requests, but give the key to a user made just for Sable, with only these privileges:

- Status: Interfaces
- Services: Dnsmasq DNS/DHCP: Settings
- Services: DHCP: Kea(v4)
- Interfaces: Neighbors: Automatic discovery
- Diagnostics: ARP Table
- Diagnostics: NDP Table
- Lobby: Dashboard

In OPNsense, add the user under **System → Access → Users**, assign those privileges, and create its API key from the same page. OPNsense downloads the key and secret as a text file once; keep it until the wizard has them.

OPNsense ships a self-signed certificate. Prefer pinning its issuer with a CA file over skipping verification. Skip verification only on a network you trust.

On a cluster, run setup on the primary. Replicas receive records through Sable replication; they do not each poll the firewall. Upgrade every node first: a node from before OPNsense support rejects the `[opnsense]` section.

## 1. Run the wizard

Open **Integrations → OPNsense Host Sync**, enter the firewall URL, and paste the key and its secret. The key and secret are kept or replaced together and go to Sable's encrypted vault, not TOML.

Choose the interfaces whose devices should appear in DNS, and whether to publish static DHCP mappings, active leases, or both. When both describe one device, the static mapping wins.

To use OPNsense only so Insights can name devices, check **Use OPNsense to find devices, even if Sable doesn't publish their names** and select no interface. The wizard skips the zones step and publishes nothing.

## 2. Map interfaces to zones

Map each interface to a zone and choose a hostname template, exactly as with [UniFi](unifi.md#2-map-networks-to-zones). Mapping uses the interface identifier, such as `lan` or `opt1`, so renaming an interface's description does not move its zone. If several interfaces share one zone, keep `{{network}}` in every template.

Enable reverse DNS when appropriate. Sable derives the reverse zone from the interface's subnet and can create missing Primary zones. The review step lists every record and zone before anything is saved.

Sable never publishes over a name you already answer with your own record, and never over a name UniFi already publishes: whichever integration published a name first keeps it, and the other lists it as skipped. A reservation in Sable's own [DHCP server](../configuration.md#dhcp-server) outranks both.

## 3. Synchronize and verify

Save the reviewed mapping, use **Sync Now**, and query a representative host's A or AAAA record and its PTR. Records display an OPNsense source badge and are read-only in the editor; change the device in OPNsense or change the mapping.

In Insights, devices the firewall knows are named after OPNsense, after any name you gave them and UniFi's. OPNsense reports no per-device traffic, so it can't find devices that never use Sable; that finding needs [UniFi](insights.md#devices-that-dont-use-sable).

## Keep it healthy

Check the card's last successful synchronization, skipped entries, and connection errors. With [alerts](../configuration.md#alerts) set up, three failed syncs in a row send an alert with the last error. A rejected key usually means its user was disabled or lost a privilege.

If you move an interface from Dnsmasq to Kea, Dnsmasq keeps listing the leases it gave out before. Sable goes by Kea for any device or interface Kea serves, so those old leases don't come back as names.

The [OPNsense configuration reference](../configuration.md#integrations-opnsense-host-synchronization) describes every setting.
