# HTTP API

Sable exposes health, operational data, zone exports, and a set of administrative actions through its HTTP listener. The API is **not** a generic REST interface for every console form. In particular, the registered zone API provides listing, exports, DNSSEC status, and Secondary-to-Primary conversion; it does not provide general JSON zone CRUD. Record changes are available to AI assistants through the [MCP server](#mcp) and to other clients through [RFC 2136 dynamic updates](../guides/dynamic-updates.md).

## Authentication and permissions

Use a per-user API token in the `Authorization: Bearer` header, over HTTPS. [Create an API token](../guides/api-tokens.md) explains ownership, group selection, revocation, and the distinction between Web and API permissions.

```sh
# SABLE_API_TOKEN is a token supplied by your local secret manager.
curl --fail-with-body \
  --header "Authorization: Bearer ${SABLE_API_TOKEN}" \
  https://dns.example.net/api/v1/zones
```

Do not paste a real token into a shared terminal transcript, documentation, or issue. Grant only the API capabilities the integration needs. Zone-specific grants further restrict which zones can be read or exported. The health endpoint is public; access to the other endpoints is subject to authentication and authorization.

The Glance integration has a special query-token compatibility path. That is not the general API authentication convention. Prefer header authentication for your own clients.

## Health, metrics, and policy

| Method and path | Result |
| --- | --- |
| `GET /api/v1/health` | JSON health snapshot. Anyone gets the status and instance ID; a caller with `metrics.read` also gets the build version, configuration revision, DNS statistics, and query-log statistics |
| `GET /metrics` | Prometheus exposition; requires `metrics.read` |
| `GET /api/v1/debug/pprof/{profile}` | This node's `heap`, `allocs`, `goroutine`, or `threadcreate` profile in pprof format, for `go tool pprof`; `debug=1` returns text, `debug=2` full goroutine stacks, and `gc=1` collects garbage before a heap profile. Requires `metrics.read` |
| `GET /api/v1/policy` | JSON policy and resolver summary, including counts, cache entries, trust anchors, and block-list sources |
| `GET /api/dashboard/stats/get?type=LastDay` | Technitium-compatible DNS Stats response for [Glance](../guides/glance.md) |

A healthy HTTP response is not a full DNS readiness test. Monitor actual queries over the transports you serve, and inspect [logs and metrics](../guides/logging.md) for failures and dropped logging events.

## Zones and DNSSEC

| Method and path | Parameters and result |
| --- | --- |
| `GET /api/v1/zones` | JSON zone array, filtered to the caller's zone permissions |
| `GET /api/v1/zones/export` | `zone=example.com`; downloadable zone text (`text/dns`) |
| `GET /api/v1/zones/ds` | `zone=example.com`; downloadable SHA-256 DS for a Sable-managed signing key; optional `key_tag` selects a particular KSK |
| `GET /api/v1/zones/dnssec` | `zone=example.com`; JSON key status for a Sable-managed signed zone |

```sh
curl --fail-with-body --get \
  --header "Authorization: Bearer ${SABLE_API_TOKEN}" \
  --data-urlencode 'zone=example.com' \
  https://dns.example.net/api/v1/zones/export
```

Zone and DS export require the relevant zone-export grant. DNSSEC status requires zone-read access. A missing zone or a zone not managed by Sable's signer returns `404` where applicable. A DS download is data for your parent-zone operator or registrar; downloading it does not publish it. Follow the [DNSSEC guide](../guides/dnssec.md).

`GET /api/v1/zones/convert-primary?zone=example.com` reviews an independent unsigned Secondary. POST form fields to `/api/v1/zones/convert-primary` to confirm conversion, optionally synchronizing first. See the [conversion API contract](zones/secondary.md#api) for the confirmation token, required permissions, and failure behavior. These endpoints are not available in released 1.1.0.

To automate record changes, use the supported [RFC 2136 dynamic-update workflow](../guides/dynamic-updates.md) for an eligible Primary zone. Do not build an integration by treating session-based `/ui/` form handlers as undocumented JSON API endpoints.

## MCP

`/mcp` is Sable's MCP server: the [Model Context Protocol](https://modelcontextprotocol.io) over Streamable HTTP for AI assistants. [Let an AI assistant manage records](../guides/mcp.md) explains setup for each client.

| Property | Behavior |
| --- | --- |
| Availability | Off until set up in **Integrations → MCP Server**. While `[mcp] enabled` is false, an authenticated request gets `404` |
| Authentication | API token in `Authorization: Bearer` only; a console session is refused. A missing or rejected token returns `401` with `WWW-Authenticate: Bearer` |
| Transport | One JSON-RPC message per `POST` with `Content-Type: application/json`, answered with one JSON response. Notifications return `202`. There is no session ID, so `DELETE` returns `405`. Batches are refused |
| Change stream | `GET` with `Accept: text/event-stream` opens a server-sent event stream; any other `Accept` gets `406`. It opens with `retry: 30000` and `notifications/tools/list_changed`, sends that notification again whenever a configuration change, local or replicated, changes what `tools/list` returns, and sends a comment every 25 seconds to keep it open. It carries nothing else. A token may hold 8 streams and the server 64; a new stream past either limit closes the oldest one it competes with. Streams close after an hour, when Sable stops, and when the client leaves |
| Protocol versions | `2025-11-25`, `2025-06-18`, and `2025-03-26` |
| Methods | `initialize`, `ping`, `tools/list`, and `tools/call`. `initialize` reports `tools.listChanged: true` |
| Tools | Each offered only while it is in `[mcp] tools`. On by default: `list_zones`, `list_records`, `add_record`, `set_records`, `update_record`, `delete_record`, `check_domain`, `allow_domain`, `block_domain`, `remove_domain_rule`, `list_block_lists`, `lookup`, `purge_cache`, `get_version`, `get_stats`, `get_dynamic_dns`, `get_cluster_status`, and `list_findings`. Off by default: `create_zone`, `delete_zone`, `add_block_list`, `remove_block_list`, `refresh_block_lists`, `block_device`, `unblock_device`, `sync_dynamic_dns`, `search_queries`, and `search_server_logs` |
| Authorization | Record reads need `zones.read` and record changes need `zones.records.write`, each checked against the zone; a zone the token cannot read is reported as not found. `create_zone` needs `zones.create` across all zones. `lookup` needs `zones.read`, `blocking.read`, or `settings.read`. `purge_cache` needs `settings.write`. `check_domain` and `list_block_lists` need `blocking.read`, and the list changes need `blocking.write`. `delete_zone` needs `zones.delete` for the zone and must repeat the zone name. `get_version` needs `updates.read`, and lists each node's version only with `cluster.read`; its `check` argument asks GitHub at most once every 5 minutes. `get_stats` needs `metrics.read`, and adds the client count and most blocked domains only with `logs.read`. `get_dynamic_dns` needs `settings.read`, and `sync_dynamic_dns` needs `settings.write`. `get_cluster_status` needs `cluster.read`. `list_findings`, `search_queries`, and `search_server_logs` need `logs.read` |
| Cluster | A replica serves the read tools and `purge_cache`, which clears only that node, and refuses every other change; send changes to the primary. `get_dynamic_dns` on a replica says to ask the primary |

Tool failures, such as a denied zone or an invalid value, come back as a tool result with `isError: true` and a readable message, so the assistant can correct its next call. Successful results carry both `structuredContent` and the same JSON as text.

## Logs

| Method and path | Purpose |
| --- | --- |
| `GET /api/v1/query-log` | Recent query events; optional `limit` must be a positive integer |
| `GET /api/v1/logs/runtime` | Runtime log data |
| `GET /api/v1/logs/runtime/export` | Runtime log export |
| `GET /api/v1/logs/queries/export` | Query log export |

Log access requires the relevant API log-read permission. Query logs can reveal browsing activity, internal names, and client addresses. Limit access and protect exported files. Persistence and retention settings determine how much history is available; see [logging](../guides/logging.md).

## Administrative actions

| Method and path | Effect |
| --- | --- |
| `POST /api/v1/cache/purge` | Purge the node's resolver cache; returns the removed entry count |
| `POST /api/v1/blocking/reload` | Run configuration/policy reload |
| `POST /api/v1/config/reload` | Run configuration reload |

These actions require their matching administrative permissions. Reload responds with `status: reloaded` on success and `422` with `status: rejected` and an error on rejection. Restart-required settings do not become effective merely because a reload succeeds. Clearing a cache also does not clear caches on clients or unrelated resolvers.

## DHCP endpoints

| Method and path | Parameters and result |
| --- | --- |
| `GET /api/v1/dhcp` | The server's `status` (on, answering, counters) and its `settings`, the `[dhcp]` section as JSON |
| `PUT /api/v1/dhcp` | Replaces the `[dhcp]` section with the body, in the same shape; returns what `GET` does |
| `GET /api/v1/dhcp/networks` | The IPv4 networks this server has an address on that no scope covers yet: `interface`, `prefix` (the server's address and length), `gateway` when the interface has a default route, and the `suggested` scope for it |
| `POST /api/v1/dhcp/probe` | Broadcasts a DISCOVER out of each network a scope serves and lists the other DHCP servers that answered in `others` (`interface`, `server`, `offered`). An interface the probe couldn't go out of is named in `error` |
| `GET /api/v1/dhcp/leases` | The leases that hold an address now, by address. `scope` limits them to one scope |
| `POST /api/v1/dhcp/leases/{address}/reserve` | Makes the lease's client a reservation on its address. An optional body sets `name` and `comment`; the name defaults to the one the lease registered |
| `DELETE /api/v1/dhcp/leases/{address}` | Ends this node's lease on the address. The client keeps it until it renews, then is offered an address again |
| `GET /api/v1/dhcp/scopes/{scope}` | One scope's settings, in the shape of a `[[dhcp.scopes]]` entry |
| `PUT /api/v1/dhcp/scopes/{scope}` | Adds the scope or replaces its settings. The path sets its `id`, and its reservations stay as they are |
| `DELETE /api/v1/dhcp/scopes/{scope}` | Removes the scope and its reservations. Its leases end when they expire |
| `PUT /api/v1/dhcp/scopes/{scope}/reservations/{mac}` | Sets the reservation for a hardware address: a body with `address`, and optionally `name` and `comment` |
| `DELETE /api/v1/dhcp/scopes/{scope}/reservations/{mac}` | Removes the reservation for a hardware address |
| `POST /api/v1/dhcp/takeover` | Pins every range of an offline cluster node, named by `node` (its ID) in the body, to the primary that receives it, so the primary serves them. Refused while the node is online |
| `POST /api/v1/dhcp/import` | Adds the reservations in another server's export, sent as the body: dnsmasq `dhcp-host` lines, AdGuard Home's `leases.json`, a Technitium scope from `/api/dhcp/scopes/get`, or a UniFi `rest/user` list. `scope` names the scope (it can be left out when there's one), and `dry_run=true` reports without saving. A reservation the scope already has is never replaced; the reply lists what was `added`, `skipped` and why |

Reading needs `dhcp.read` and changing needs `dhcp.write`. Replacing the whole section with `PUT /api/v1/dhcp`, saving or removing a scope, or taking over a node's ranges, needs `settings.write` too, since a scope's domain becomes a Primary zone and its router and DNS servers go to every client. Changes are validated as a whole, like an edit to `sable.toml`, and a replica refuses them. Keys are the ones in [the DHCP configuration](../configuration.md#dhcp-server), and durations are strings such as `12h`. An unknown key is refused.

```sh
curl --fail-with-body -X PUT \
  -H "Authorization: Bearer $SABLE_TOKEN" -H "Content-Type: application/json" \
  -d '{"address":"192.168.1.20","name":"printer"}' \
  https://sable.example.net/api/v1/dhcp/scopes/lan/reservations/00:11:22:33:44:55
```

## Cluster endpoints

| Method and path | Purpose |
| --- | --- |
| `GET /api/v1/cluster` | Inspect the local cluster view |
| `GET /api/v1/cluster/nodes/{node}` | Inspect a member |
| `POST /api/v1/cluster` | Initialize a cluster |
| `POST /api/v1/cluster/enrollment-tokens` | Create an enrollment token |
| `POST /api/v1/cluster/enroll` | Enroll a node |
| `POST /api/v1/cluster/sync` | Request synchronization |
| `POST /api/v1/cluster/nodes/{node}/promote` | Promote a member using the supported handoff/recovery workflow, or keep this node as primary when another primary shares its term |
| `DELETE /api/v1/cluster/nodes/{node}` | Remove a member |
| `DELETE /api/v1/cluster/membership` | Leave the cluster |
| `DELETE /api/v1/cluster` | Delete the cluster |

Read the [cluster guide](../clustering.md) before using mutation endpoints. Requests depend on the current role and operation; promotion and membership deletion are not interchangeable recovery actions. The guide documents the operational sequence; the [registered handlers](../../internal/web/cluster.go) are the exact request contract for the build you run.

## Build a resilient client

Check HTTP status and content type before parsing a response. Not every error is JSON: zone downloads can return plain-text errors. Do not retry a mutation blindly after a timeout; first inspect whether it took effect. Treat `401` as an authentication problem and `403` as an authorization problem, rather than repeatedly retrying a denied action.

The [route table](../../internal/web/routes.go) is the authoritative inventory for a specific source revision. Check your installed release before relying on endpoints added after it; this page is not a promise of a broader 1.0 compatibility policy.

Catalog discovery and bulk import are currently console workflows under **Zones → Import from Catalog**; there is no public JSON catalog-import API.
