# Understand your network with Insights

Insights reads what Sable already records and tells you what changed, what each device is, and what is worth a look. Every finding shows the evidence behind it and links to the exact queries in the query log, so you never have to take Sable's word for it.

Insights runs entirely on your server. It uses fixed rules and lookup tables, not machine learning or a cloud service, and none of it runs while Sable answers DNS.

## Before you begin

Insights needs query logging, which is on by default. Open **Insights** from the sidebar or the command palette. You need permission to read logs, blocking, or both; each section shows only what you may read.

Right after an upgrade, Sable fills in device history and app counts from the query log it already keeps, so Insights knows which devices were already on the network from the first day. App failures count from the upgrade on, since most of what failed before is what the upgrade fixed.

![Insights Overview with the summary sentence, device metrics, and findings](../assets/screenshots/insights.png "The Overview opens with one sentence about what stands out, then the findings behind it.")

## The Overview

The Overview opens with one sentence about what stands out, such as "dock-camera-02 went quiet, breakroom-display is 13× busier than usual, and file-server woke up at 3 AM." Select a name in it to open that finding. Below it are the numbers for the selected range and **Worth a Look**. Insights opens on the range you picked last, in each browser.

Each finding opens a drawer with fact cards, **Why Sable surfaced this**, what it could mean, and **How Sable decides**. Findings with a shape to them also draw it: a device that went quiet or got busy is shown beside each day of its week before, one active at an unusual hour beside its usual day, and a check-in as one mark per lookup across the last day. Point at or tap a bar to see its count, or drag across the bars to read each in turn. Use **View Query Logs** to see the exact queries it counted.

Insights reports:

- **New device on the network.** A device first seen during the range, while Sable was already watching.
- **Went quiet** and **Unusually busy.** A device's last day compared with its own average over the week before.
- **Active at an unusual hour.** A device with a steady daily routine that was busy at an hour it had not used in two weeks.
- **Talking somewhere new.** An appliance, such as a camera, doorbell, or TV, that started calling services it never used. A laptop doing the same is ordinary and is not reported.
- **Started using a new app.** A device that began using an app, such as Discord or Zoom, it had not used before.
- **Checks in on a schedule.** A name only one device looks up, again and again, at a steady interval through the night. This is how a smart device's heartbeat looks, and also how software phoning home looks.
- **Devices that don't use Sable.** Devices UniFi shows online and busy that never sent Sable a lookup, and networks whose DHCP hands out other DNS servers. See [Devices that don't use Sable](#devices-that-dont-use-sable).
- **Blocking findings.** Names that were blocked before you allowed them, block lists that stopped updating, and lists that add little of their own.

**Top Apps** and **Busiest Devices** rank the whole network for the selected range. Top Apps leaves out device platforms, such as UniFi or a printer's cloud; the [Apps](#apps) tab lists those too. Open an app to see the domains it used, each linked to its queries, and the devices that used it. Open a device to see its details.

## Devices

The **Devices** tab lists every device that sent queries in the range. Sable keeps a device's addresses together through the names you give it, UniFi or [OPNsense](../configuration.md#integrations-opnsense-host-synchronization), [Sable's DHCP leases](../configuration.md#dhcp-server), and the server's neighbor table, so a laptop's IPv4 and changing IPv6 addresses count as one device. An address a device gave itself because DHCP hadn't answered yet, such as `169.254.203.47`, is counted with its device when Sable can tie it to a hardware address, and otherwise left out: it's a few seconds of a computer waking up, not a new device. Its lookups stay in the query log.

The machine Sable runs on is marked **This server**, and the rest of its cluster **Sable node**. What Sable looks up for itself on a timer, such as its dynamic DNS updates, UniFi and OPNsense syncs, and block list downloads, never counts as a check-in.

![Insights Devices tab listing devices with their type and traffic](../assets/screenshots/insights-devices.png "Each device shows its name, hardware and IP address, and what Sable thinks it is.")

Open a device to see its maker, apps, busiest domains, and first-time domains. Names that never leave your network, such as `.local` (Bonjour and AirPlay), `.home.arpa`, `.internal`, and `.invalid`, don't count as first-time domains, and neither do they count toward **Talking to new places**.

When Sable is the [DHCP server](../configuration.md#dhcp-server), a device with a lease shows it under **DHCP Lease**: the address, its scope, and when the lease ends. **Reserve Address** keeps that address for the device's hardware address from then on, the same as **Reserve** on the DHCP page, and the lease's name comes with it. It needs `dhcp.write`; without `dhcp.read` the section isn't shown.

Its **Blocking** section names the rule set the device uses and what put it there, with the pencil to change it. Below that, each of the rule set's schedules shows whether it's on or paused and when it next starts or ends. **Block Everything** blocks every domain but the allowed ones for the device for a while; see [Blocking everything for a device](../configuration.md#blocking-everything-for-a-device).

### Find a device

Search the list by name, hardware or IP address, maker, or type. The filters beside the search narrow it to one type, or to devices that are new, named, unnamed, or not using Sable. The page's address keeps the search and filters, so they last through a range change or a reload.

**Search Devices** in the command palette opens the list with your search already in place.

### Name a device

Use the pencil beside the device's name. A name follows the hardware address when Sable knows it, so it survives IP changes.

When a device has more than one name, Sable uses yours first, then the name UniFi reports, then the name OPNsense reports, then the name on its [DHCP lease](../configuration.md#dhcp-server) (its reservation's name, when the reservation has one), then a [local host override](../configuration.md#local-host-overrides), then reverse DNS. The badge beside the name says which one it is. The dashboard's client rankings use the same order.

### What a device is

Sable names the maker from the device's hardware address and guesses its type from the maker, its name, and the services it talks to. **What it is** shows the guess, how sure Sable is (**Confident**, **Likely**, or **Unsure**), and the clues behind it.

When a guess is wrong, use the pencil beside it and choose the right type. The first choice, marked **(detected)**, hands the decision back to Sable. Your correction is kept against the hardware address, like a name.

Devices with a private, randomized hardware address have no maker, so their type rests on their name and the services they use.

### Devices that don't use Sable

With [UniFi](unifi.md) connected, Insights compares what UniFi says is online with what asks Sable. A device that UniFi shows connected and passing traffic for the last 24 hours, with no lookup from any of its addresses, doesn't use Sable. It may have DNS set by hand, like a TV with `8.8.8.8` built in, or use a VPN or DNS over HTTPS. Either way, blocking, logging, and Insights can't see it. OPNsense reports no traffic counts, so this needs UniFi.

Insights lists every such device in one finding, **Not using Sable**, so a new one can alert. The Devices tab lists them too, under **Not Using Sable**, and each one's drawer says so. Insights also reports a network whose DHCP hands out a DNS server that isn't Sable, such as a guest network handing out `1.1.1.1`.

Sable checks every address tied to a device before calling it silent: the ones UniFi lists, including every IPv6 address it has seen, any address Sable has seen with the device's hardware address, and IPv6 addresses built from it. On a cluster, a lookup to any node counts, so the finding waits until every node has reported. Two things keep it from blaming devices wrongly:

- **Gateway forwarding.** When a network's DHCP hands out the UniFi gateway and the gateway forwards to Sable, every lookup arrives as the gateway's. Insights leaves that network's devices out and says so in a separate finding instead.
- **Devices that are supposed to be quiet.** Use **That's Normal** on the finding to mark every device it lists. A device you haven't marked brings the finding back. Marked devices are listed under the findings card, where **Show Again** undoes it.

Change how long a device must stay silent in [Insights Settings](#choose-what-insights-shows-and-alerts). Sable needs a day of UniFi readings before it can tell traffic across the whole window, so a new setup reports nothing for the first day.

### Devices Sable refuses

A device can ask Sable and still get nothing back. When Recursion Access doesn't cover its address, Sable refuses every lookup it sends. Most devices quietly fall back to IPv4, so the problem can hide for days. Insights reports such a device as **Lookups refused** once Sable has refused it at least 10 times across at least 2 hours of the last day.

It only reports devices that look local: ones Sable has seen on the network by hardware address, or with an address on a network Sable is attached to. Lookups refused from elsewhere on the internet never raise it. The finding lists the addresses, the names the device looked up, and a link to **Settings → Recursion**. It clears once the policy covers the device. See [recursion access](../configuration.md#recursive-resolution-and-forwarding) for what private access covers.

## Apps

The **Apps** tab lists every app anything on the network used in the range, busiest first. Sable knows an app by the domains it owns and counts every lookup of them, so a quiet app, such as a tablet's sync service, shows up as surely as a busy one.

![Insights Apps tab listing apps with their devices, queries, and failures](../assets/screenshots/insights-apps.png "Each app shows its category, how many devices used it, and how many of its lookups failed.")

Each app shows how many devices used it, its queries, and **Failed**: the lookups Sable refused or could not answer. An app is marked **Failing** while at least 1% of its lookups in the last hour failed, and at least 5 of them, so a single upstream timeout doesn't mark it and a fixed problem clears within the hour. Under a failing app's count, the share is the last hour's, the one that made it **Failing**. The range still counts what failed before. A common cause is a device outside the networks allowed to use Sable, such as one asking from a public IPv6 address; see **Settings → Recursion**.

Open an app to see its facts, **Failed lookups**, its busiest domains, and the devices that used it. Each failed domain links to exactly those failures in the query log, and each device shows how many of its lookups failed.

### Find an app

Search the list by name or category. The filters beside the search narrow it to one category, or to apps that are failing, blocked, or new. The page's address keeps the search and filters, so they last through a range change or a reload.

**Search Apps** in the command palette opens the list with your search already in place.

## Share a finding, device, or app

Each finding, device, and app has its own address while its drawer is open, such as `/insights/devices/mac:3c:22:fb:01:02:03?range=week`. Use **Copy Link** in the drawer to copy it, bookmark it, or send it to someone who can open Insights. The link keeps the time range. Browser **Back** closes the drawer, and **Forward** opens it again.

A link to a finding opens it only while Insights still shows it. If the finding has cleared up, been hidden, or falls outside the range, the drawer says so. A link to a device's IP address opens the device that address belongs to now, even after Sable learns its hardware address.

## Hide what you have seen

Use **Hide Finding** beside **Why Sable surfaced this** in a finding's drawer, then choose how long to hide it:

- **For a Day** hides it until tomorrow.
- **For a Week** hides it for a week.
- **That's Normal** hides it until you show it again.

A finding hidden for a day or a week comes back when the time is up, if it still applies. Hiding applies to everyone who uses Insights. Hidden findings are listed under the findings card, where **Show Again** brings one back. You need permission to change settings to hide findings.

## Choose what Insights shows and alerts

Use **Settings** beside the range control at the top of Insights to open **Insights Settings**.

Each kind of finding has three choices:

- **Show and alert** shows it in Insights and sends each new one as an alert. Everything that is news starts here.
- **Show only** keeps it in Insights without sending alerts.
- **Off** stops Insights from looking for it at all.

Some kinds have limits you can change, such as how many lookups make a device **Unusually busy**, or how many new domains make it **Talking to new places**. Raise a limit to hear less, or lower it to hear more. The findings that compare block lists are never news, so they can only be shown or turned off. **Reset to Defaults** puts every choice and limit back the way Sable ships them.

Anyone who can read logs can see these settings. Changing them needs permission to change settings.

You can also set these in `sable.toml`; see [Devices and Insights](../configuration.md#devices-and-insights).

## Get alerts

Sable can send each new finding worth a look to your phone, a chat channel, a webhook, or your browser, and it skips anything you hid. Each alert's **Open Finding** button opens that finding in Insights. Set up where alerts go in **Settings > Alerts**. See [Get alerts](alerts.md).

The bell beside **Settings** shows whether Insights alerts are **On**, **Paused**, or **Off**. Hover over it to see why, or click it to open **Settings > Alerts**.

## What Insights collects

Insights keeps a few things beyond the query log, all in Sable's own database on this server:

- **When each device was first and last seen,** overall and for each name it looked up.
- **The hardware behind each address,** read once a minute from the server's neighbor table and, when [UniFi](unifi.md) or [OPNsense](../configuration.md#integrations-opnsense-host-synchronization) is set up, from the controller or firewall. When Sable is the [DHCP server](../configuration.md#dhcp-server), each active lease is recorded too, after it changes and once a minute. With a cluster, the node that leads hands these to the other nodes.
- **The findings you hid or snoozed.**

It does not touch the query log itself (that is **Settings > Logging**), the numbers on the dashboard, the names and types you gave devices, or the records UniFi and OPNsense publish.

## Turn Insights off

Turn off **Insights** in **Settings > General** to stop all of it. Sable asks once, with **Also delete what Insights has collected** checked. While it is off:

- Sable stops recording which devices it sees and what hardware they are, and stops looking for findings.
- Insights leaves the sidebar and the command palette, and the Insights alerts in **Settings > Alerts** fold away.
- The dashboard names clients only from the names you gave them, local hosts, and reverse DNS. Names from UniFi, OPNsense, DHCP leases, and the neighbor table go away.
- The MCP `list_findings` tool says Insights is off.
- In a cluster, every node follows the primary, and each deletes its own copy when the primary does.

**Delete Insights Data** under the switch deletes what Insights holds without turning it off. Both are recorded in the audit log.

Turning Insights back on starts fresh. It does not fill device history in from the query log still there, and for the first hour it treats devices it has not seen yet as ones that may have been there all along.

## Blocking

The **Blocking** tab shows blocked queries, the clients and domains behind them, and how much each block list contributes that no other list covers.

![Insights Blocking tab with blocked query rankings and block list contribution](../assets/screenshots/insights-blocking.png "Compare what each list adds before removing one.")
