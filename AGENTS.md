# AGENTS.md

Sable is a DNS server written in Go. One static binary holds the DNS server, the admin API, the MCP server, and the web console. This file is for AI coding agents. People should start with [README.md](README.md) and [docs/](docs/index.md).

## Before you start

- Branch from the latest `origin/main`, not a local `main`. Local branches go stale quickly.
- If the work comes from an issue, read the issue first. If it has a **Decisions** comment, those answers are final. If you think an approved design should change, say so and wait for an answer before building something different.
- Before writing a new script or tool, search `scripts/` and the mage targets for one that already does the job. Extend it instead of adding a second one.

## Where things live

| Path | What it holds |
| --- | --- |
| `cmd/sable` | The binary's entry point |
| `internal/dnsserver` | The DNS data plane: query handling, cache, and the blocking decision |
| `internal/web` | HTTP server, console handlers, JSON API, and the MCP server (`mcp*.go`) |
| `internal/web/pages` | Console components in templ (`*.templ`) and their generated `*_templ.go` |
| `internal/web/pages/components` | Shared console building blocks, such as `Icon` and `Dialog`, used across pages |
| `internal/web/assets` | `app.js`, `app.css`, vendored htmx, and fonts, embedded and fingerprinted |
| `internal/config` | The TOML configuration and its validation |
| `internal/store` | SQLite and PostgreSQL storage |
| `internal/insights` | Insights findings, with `devices` and `blocking` analyzers |
| `internal/alerts`, `internal/cluster`, `internal/unifi`, `internal/dynamicdns`, `internal/update` | The features their names say |
| `internal/routers` | What Sable reads from a router, whichever router it is: networks, hosts, connected clients, sync plans, naming, and the host grace window. `internal/unifi` fills it from a UniFi controller, and `internal/opnsense` from an OPNsense firewall |
| `internal/outbound` | HTTP clients for Sable's own outbound calls that resolve names through Sable before the host's resolver |
| `internal/weekly` | Windows that repeat each week, such as a rule set schedule, and whether one is on at a time |
| `scripts/demo` | The Vandelay Industries demo: three nodes, a mock UniFi controller, and 30 days of traffic |
| `scripts/browser` | Playwright browser tests and the screenshot engine (`screenshots.cjs`) |
| `docs/` | Architecture, UI and accessibility contracts, configuration, guides, API reference, and releasing |

Read [docs/architecture.md](docs/architecture.md) before changing how the parts fit together.

## Build and check

Use the mage targets. They set `GOEXPERIMENT=jsonv2`, so set it yourself when you run `go` directly.

| Command | What it does |
| --- | --- |
| `go tool mage build` | Builds `bin/sable` |
| `go tool mage generate` | Regenerates templ components and third-party notices |
| `go tool templ generate -path internal/web/pages` | Regenerates templ components only |
| `go tool mage verify` | Checks generated files, runs every test, and runs `go vet` and staticcheck (`staticcheck.conf`) |
| `go tool mage race` | Runs the tests with the race detector |
| `go tool mage bench` | Runs the DNS, storage, and blocking benchmarks |
| `go tool mage devDemo` | Runs the Vandelay demo with hot reload; open http://localhost:5381 |
| `go tool mage dev` | Runs one server from your own `sable.toml` with hot reload; open http://localhost:5381 |
| `go tool mage clusterFaults` | Runs the fault-injection harness on real 3 to 5 node clusters |
| `go tool mage clusterSoak` | Repeats long randomized fault runs; `SABLE_CLUSTERFAULT_RUNS` and `SABLE_CLUSTERFAULT_STEPS` size it |

Before every push, run `go tool mage verify` and `gofmt -l .`. `gofmt -l .` must print nothing. `verify` doesn't check formatting, but CI does.

Never edit a `*_templ.go` file by hand. Change the `.templ` file, regenerate, and commit both.

CI runs five checks on every PR:
- **Quality:** formatting, `go mod tidy`, `mage verify`, and `govulncheck`
- **Race detector**
- **Browser regression**
- **Release artifacts**
- **Scripted and randomized faults:** `mage clusterFaults`. A failing randomized run logs `SABLE_CLUSTERFAULT_SEED` and `SABLE_CLUSTERFAULT_STEPS` to replay it. The same workflow runs `mage clusterSoak` nightly.

### Browser tests

Each `TestBrowser…` test in `internal/web/*_browser_test.go` serves Go fixtures and drives a script in `scripts/browser/`. On a Mac with Chrome installed:

```sh
PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci --prefix scripts/browser
SABLE_TEST_BROWSER="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  GOEXPERIMENT=jsonv2 go test -count=1 -tags=browser -run TestBrowser ./internal/web
```

Elsewhere, run `scripts/browser/node_modules/.bin/playwright install chromium` and leave `SABLE_TEST_BROWSER` unset.

A browser test must pass on a slow CI machine too. Wait for the request or state it depends on, never a fixed delay. For example, a test that hides something and then opens a link waits for the hide request to finish first.

## Code conventions

These keep the codebase DRY and the hot path fast. Follow them in new code, and fix what you touch.
- **One service per domain.** Each domain has one service that every surface uses: the console, the JSON API, and MCP. Zones and records go through `zoneService`, and blocking rules through `policyService`, in `internal/web`. A new surface is an adapter over the service, never a second copy of its rules. The service owns normalization, authorization, the replica check, the SOA serial, the audit entry, and NOTIFY. Every audit entry goes through `server.audit`.
- **Names and rules mean one thing everywhere.** Names match as lowercase FQDNs. A record's identity is its owner, type, and data compared the way DNS does (`sameRecord`); TTL isn't part of it. The block and allow lists are exclusive: adding a domain to one removes it from the other.
- **Declare routes once,** in `routeTable` (see [Secrets and security](#secrets-and-security)).
- **No hand-rolled body limits or error JSON.** A handler doesn't call `http.MaxBytesReader` or build its own error map. Use the route's `bodyLimit` and the helpers in `internal/web/respond.go`: `server.render` for a templ component (it logs a failed render), `apiError` for a JSON error, and `decodeJSON` for a JSON body. Add a helper rather than a third copy of a pattern. An error a client sees is written for that person; never echo `err.Error()` to a client.
- **No N+1 queries.** A handler runs a fixed number of store queries, not one per zone or row. Page and export with a cursor on `id`, not `COUNT(*)` plus OFFSET.
- **Transactions go through `withTx`.** In `internal/store`, wrap multi-statement writes in `store.withTx(ctx, "what", func(transaction *sql.Tx) error { ... })` from `tx.go`. It begins, rolls back on any error, and commits, so a function never calls `BeginTx`, `Rollback` or `Commit` itself.
- **Store SQL goes through the store helpers.** Read and write `sable_metadata` with `getMeta`, `setMeta`, `setMetaIfAbsent`, `updateMeta` and `deleteMeta` in `meta.go`. Build a query from pieces with `newSQLBuilder()` in `dialect.go`: `Bind` returns each value's placeholder in order and `Values` binds a multi-row INSERT tuple. Check the schema with `tableHasColumn` or `tableColumn` rather than another `PRAGMA table_info` copy.
- **Keep functions under about 80 lines.** Split a long function into named steps, as `Compile` in `internal/dnsserver/runtime_compile.go` does, rather than leaving one long body.
- **Keep files to one concern.** When a file grows past roughly 1,000 lines or mixes jobs, split it by job. Moving code is its own PR with no behavior change.
- **No `Msg.Copy` on the hot path** without a comment saying why the copy is needed.
- **Benchmark hot-path changes.** Put `go tool mage bench` numbers from before and after in the PR.
- **Release in a `defer`.** Unlock mutexes, close channels, and release waiters in a `defer`, so a panic can't strand them, as `inflightGroup` does.
- **A bug fix comes with a test** that fails without the fix.
- **Delete dead code** in the PR that leaves it unused. Don't keep an unused function or component around for later.

## The Vandelay demo

Check UI work in the demo, not in a custom seed.
- `go tool mage devDemo` runs the demo under Air, which gives you hot reload. Saving a `.go`, `.templ`, `.css`, or `.js` file regenerates the templ components, rebuilds, and restarts the demo with its data kept.
- Open http://localhost:5381, Air's proxy in front of the demo, and the page reloads itself after each rebuild. The demo answers directly at http://localhost:5391, but there you reload by hand.
- A rebuild can take up to a minute, so finish a batch of edits before you look.
- The reload works because mage hands the demo the hash of Air's reload script, and the console's Content Security Policy lets that one inline script run. Any other inline script is still blocked, just as in production.
- The demo signs you in on its own. Stay on `localhost`; `127.0.0.1` shows the sign-in page because the cookie is per host.
- `go tool mage dev` does the same for a single server using your own `sable.toml`, which isn't in the repository. Air expects that server on port 5380. Both targets use port 5381 for the proxy, so run only one at a time.
- The demo uses ports 5381, 5391-5393, 5491-5493, and 8555-8557. If another demo already holds them, don't stop it. Run yours on other ports instead:
  1. Change `8555+index` in `scripts/demo/main.go` to another range.
  2. Pass `-base-port`.
  3. Revert the file.
- When you're done, leave your demo or preview running so the user can click around.

## The web console

The console is server-rendered templ with vendored htmx 4 and small, dependency-free helpers in `app.js`. There is no Node runtime, bundler, or frontend framework. [docs/ui.md](docs/ui.md) and [docs/accessibility.md](docs/accessibility.md) are the contracts; read them before UI work.

- The Content Security Policy is `script-src 'self'` and `style-src 'self'`. That rules out inline `<script>`, `<style>`, `style=""` attributes, and `eval`. Behavior goes in `app.js` and styles in `app.css`. Script may still set `element.style`.
- htmx can process a swapped fragment at any time, so every `app.js` helper must be safe to run more than once. Content can also arrive without an htmx swap, so watch the page for added elements rather than only listening for htmx events. A helper that sets up elements by selector goes in `swappedContentSetups`, which runs it on the page and on every fragment that arrives.
- Use htmx 4 event names, such as `htmx:after:swap`. The htmx 2 camel-case names (`htmx:afterSwap`) never fire.
- `internal/web/assets/assets_test.go` pins some exact CSS and JS text. When you change one of those rules on purpose, update the test with it.

### Design quality

Every screen should look finished: polished, responsive, and consistent with the rest of the console. A new screen should look like it was always there.

- **Follow the design system.** Isotope is the source of truth ([docs/ui.md](docs/ui.md)). Use its tokens in `app.css` (`--background`, `--card`, `--muted`, `--border`, `--ring`, and the rest) rather than hard-coded colors, the status tokens (`--success`, `--warning`, `--danger`, `--info`) for state colors, the spacing tokens (`--space-1` and up) rather than raw margins and gaps, the existing type sizes, and Lucide icons. Set DNS data such as names and addresses in monospace.
- **Reuse before you build.** Start from the closest existing screen and copy its structure, spacing, copy style, and states. Use the shared templ components before writing markup:
  - `SettingsCard`, `SettingsSaveButton`
  - `DetailDrawer`, `DetailDrawerContent`
  - `StatCard`, `RankedPanel`
  - `SearchField`, `Toast`, `UpdateIndicator`
  - `CopyButton`, `CopyLinkButton`, `ScrollFadeHint`, `Icon`
  - `components.Field` for a labelled control with help text (it wires `aria-describedby`), `components.SwitchField` for a switch row, and `components.ChoiceCard` for a radio or checkbox with a title and description
  - `components.Dialog` with `components.DialogFooter`, and `components.ConfirmDialog` for a dialog that asks before one action
  - `components.Button` for a labeled button, or a link styled as one
  - `components.Card` with `components.CardHeader` for a card, its title, description, and header actions
  - `components.Tabs` for a page's tab strip, as tab buttons or, with `Nav`, as links; in `app.js`, every tab set runs on `setupTabSet`, which takes an `onSelect` for what else a choice changes
  - `components.EmptyState` for what a list or panel shows when it has nothing in it
  - `components.FactList` with `components.Fact` for labelled facts, such as the tiles in a drawer (`Wide`, `Full`, and `CopyID` for a copy button)
  - `components.PageHeader` for a page's title and description, with any `Actions` beside them
  - `components.DataTable` for a desktop table: its caption and column headings, with the body rows as children
  - `components.Badge` for a status label (pick a `Tone`) or a count chip (`BadgeCount`)
  - `components.Menu` for a dropdown menu: its trigger, with the panel as children; it closes on an outside click or Escape
  - In `app.js`, `createPopover` for any other panel that opens from a trigger, such as a picker or the account menu: it keeps one open at a time and closes it on an outside press
  - `components.ChartTooltip` for a chart's hover reading, filled and placed by `chartTooltipRow` and `placeChartTooltip` in `app.js`

  Format numbers, byte sizes, and plurals with the helpers in `pages/format.go`, and times with `pages/time.go`, rather than writing another one.

  Use the shared `.field-help` class too. Put `.button` (with `outline`, `compact`, and `destructive`) only on an element `components.Button` or `components.Menu` cannot draw, such as a file `<label>`.

  If a pattern shows up twice, make it a component and use it in both places. Add a parameter to a shared component instead of copying its markup.
- **Give every control all its states:** hover, visible keyboard focus, pressed, disabled, and loading.
  - A first load shows a skeleton shaped like the content, like `RankedPanelSkeleton`.
  - A refresh shows `UpdateIndicator`.
  - A button whose request is running is disabled (`hx-disable`) and shows a pending label, such as **Saving…**.
- **Handle empty and error states.** An empty state says in one line why it's empty, like the Insights "Nothing needs your attention" card; draw it with `components.EmptyState`. An error says what went wrong and what to do next.
- **Keep motion subtle.** Hover effects and state changes are quick transitions of about 150ms ease, matching the existing rules. Motion should explain a change, not decorate. Under `prefers-reduced-motion`, remove motion that isn't essential.
- **Balance the layout.** Align to the 4px grid, keep rows from feeling cramped, and keep one clear primary action per area.
- **Make it responsive.** Check every screen at 1218×787 (laptop) and 390×844 (phone), in light and dark, with no sideways scrolling. Safari lays some things out differently from Chrome, so check it for layout changes.
- **Lay a page out by its own width.** Write breakpoints for page content as `@container page (...)` queries, not `@media`, so the page also works on the right page of book mode on a foldable such as the iPhone Duo. Keep `@media` for the window itself: the sidebar, the command palette, and notifications. See [docs/ui.md](docs/ui.md#page-widths-and-book-mode).

### Console conventions

- **Help text:** one short sentence about one thing.
- **Shapes:** buttons, segmented controls, sidebar nav items, and the account button are pills (`border-radius: 999px`). Icon-only buttons and avatars are circles. Form fields, cards, rows, the Settings tab bar, and decorative icon tiles stay rounded rectangles. A segmented tab bar that can wrap to two rows uses concentric rounded rectangles instead of pills (a `1rem` track around `.75rem` tabs).
- **Dependent controls:** a control that only matters while a switch is on is hidden while it's off (use CSS `:has()`), not dimmed.
- **Buttons:** one job per button, with Title Case labels such as **Copy Link** and **Show Again**. A status indicator links to where its setting lives rather than opening a small dialog of its own.
- **Dialog and drawer headers** hold only the title and the close X. Actions go in the footer, or at the end of the section heading they belong to. An action that changes something gets a text label; copy and close may be icons alone.
- **Drawer footers** hold only the drawer's actions, right-aligned with the main one last. They have no Close button, since the X and Escape close a drawer, and a drawer with no actions has no footer.
- **Phone dialog footers** put the main action on top and the dismiss button at the bottom. Keep the main button last in the markup, mark the dismiss button `data-dialog-close`, and let the shared `.dialog-footer` rule do the rest.
- **Searching a long list:** the search bar goes inside the card, under its header (`.log-search-bar`), with its filters in the same bar. Keep the search and filters in the page address, and add a matching **Search** action to the command palette (`CommandSearchOption`).
- **Drawers with their own address:** reuse the routed drawers from `app.js` (`data-drawer-route`, `data-dialog-url`) and put `CopyLinkButton` in the drawer.
- **Scrolling text boxes:** mark the box `data-scroll-fade`, wrap it in `.scroll-fade-frame`, and add `ScrollFadeHint`. It fades the edge that has more to read and shows a chevron, like the sidebar.
- **Icons in flex buttons:** when CSS resizes a `.nav-icon` inside a flex button, set `flex-basis` to the same size (or `flex: none`), or Safari wraps the label.

## The DNS data plane

The query path in `internal/dnsserver` runs for every lookup. `ServeDNS` leads to `resolveRequest`, which leads to `policyDecision`.

| File | What it holds |
| --- | --- |
| `handler.go` | The `Runtime`, `Handler`, and configuration types |
| `runtime_compile.go` | `Compile`, which validates a `RuntimeConfig` and builds a `Runtime` |
| `lifecycle.go` | Starting, activating, restoring, and shutting down a `Handler` |
| `resolve.go` | `ServeDNS`, request coalescing, stale answers, and prefetch |
| `authoritative.go`, `authoritative_dnssec.go` | Answers from local zones and hosts, and their DNSSEC proofs |
| `upstream.go` | Forwarder exchange, retries, health, and DNSSEC validation of answers |
| `policy.go` | The block and allow decision, and blocked responses |
| `querylog_record.go` | Turning a finished query into a query log entry |
| `zone_transfer.go` | AXFR, IXFR, NOTIFY, and secondary and stub zone refresh |

- Every listener shares `acceptRequestHeader`, and `ServeDNS` recovers a panic into SERVFAIL. A new listener uses both, and a new goroutine that serves packets recovers too, as the DoQ streams do.
- Every writer of the runtime holds `activationMu` and rebuilds from the latest runtime. Don't change shared state, such as the validator, before the swap.
- Keep new work off that path. Do analysis in the background, on data that's already stored.
- A change that has to touch the path must not add allocations. Show that with a benchmark (`go tool mage bench`).

## Configuration and clusters

- Configuration is decoded strictly, so an unknown key is an error. A build that doesn't know a key can't read a file that has it. Clusters mix versions during upgrades, and configuration replicates from the primary, so plan for older nodes when you add a key. Say what to do in the release notes' "Upgrading" section.
- Only the primary accepts writes. A new write path must refuse on a replica the way existing ones do (`primaryWriteControl`, and `mcpReplica` for MCP tools).

## Storage

- A schema change is a new step at the end of `migrations` in `internal/store/migrate.go`. Never change, renumber, or remove a step that has shipped.
- A step runs outside a transaction and is recorded only once it finishes, so it must be safe to run again. Backfill a large table in chunks of IDs, and build an index on a large PostgreSQL table with `createIndexConcurrently`.
- Test a schema change against both SQLite and PostgreSQL (`SABLE_TEST_POSTGRES_DSN`).
- Add an index for every column a query or prune filters on.
- Delete in short transactions over chunks of IDs, off the query-log writer loop, so a big prune can't time out or block writes.
- Escape user text in a `LIKE` pattern with `escapeLike` and an `ESCAPE` clause.
- Check `rows.Err()` after every row loop.

## Insights

- Findings come from stored data, never from the DNS path. A new area implements `insights.Analyzer` and returns `insights.Finding` values with a typed `Subject` and evidence (reasons and facts). Don't build one-off pages.
- Use deterministic rules. No hosted AI, and don't call Insights "AI".
- An operator's corrections, such as a device name or type, stay tied to the device's hardware address.
- While Insights is off, nothing may collect device data.
- A device-type clue lists only the hostnames the device itself talks to, never the company's website. Otherwise a laptop that visits the site gets counted as the device.

## Secrets and security

- Provider credentials, webhook URLs, and tokens live in the encrypted vault, not in `sable.toml`.
- A secret must never reach a log line, an error message, or the console. Go's HTTP client errors include the full request URL, so drop the URL when it carries a key.
- Never print API tokens, or command lines and environment variables that hold them. That includes the `mcp-remote` processes on a developer's machine.
- Declare every HTTP route once, in `routeTable` in `internal/web/routes.go`. Its entry says who may call it, its body limit and timeout, and whether a replica accepts it. A route without an access policy stops the server from starting. Don't call `http.MaxBytesReader` in a handler; set `bodyLimit` on the route.
- `callMCPTool` refuses a call whose token lacks the tool's `grant` before the tool runs. A zone tool still checks the zone it is asked about. Write tools refuse on replicas. See [docs/guides/mcp.md](docs/guides/mcp.md).

## Docs and writing

- Write docs in plain, short sentences. Name console controls in bold, as they appear: **Settings → Alerts**.
- Update the matching guide, `docs/configuration.md`, or `docs/reference/api.md` in the same PR as the change.
- Release notes live in `CHANGELOG.md`, one section per version. Write them the way [docs/releasing.md](docs/releasing.md#release-notes) says: headings that name what the reader gets, a bold takeaway per bullet, and no development story.
  - A beta's notes may compare it with earlier betas.
  - A stable release's notes describe only the change since the last stable release. They never mention betas, commit hashes, or PR numbers, and `docs/docs_test.go` enforces that.

## Commits, pull requests, and releases

- Commit as Nicholas Penree <nick@penree.com>, never as the container's `Claude` identity. Cloud sessions get this from `.claude/hooks/git-identity.sh` at start; if `git config user.email` isn't `nick@penree.com` before your first commit, run that script. Leave out `Co-Authored-By` and `Claude-Session` trailers, and the "Generated with Claude Code" line in PR descriptions.
- Use one branch and one PR per feature or fix. Two changes in one PR get two commits; list them in the PR description.
- A PR that changes the console includes screenshots from the Vandelay demo of every view the diff changes, not a sample: each card, dialog state, and tab it touches. For UI that already exists, show before (`main`) and after (your branch) of the same view at laptop and phone widths, in a before/after table with the phone shots in a `<details>` block. For new UI, show dark and light, and a phone where it matters. Look at every shot yourself before posting it.
  - Take them with `scripts/browser/screenshots.cjs`: `buildDemo`, `startDemo`, `capture`, and `stopDemo`. A shot's `open(page)` can open a dialog or drawer before the picture.
  - For before shots, build from a worktree of `origin/main`, including its demo tool. A branch's demo can write configuration keys that `main` rejects.
  - Put the images on the orphan `pr-screenshots` branch, under a folder named for the PR number. Link them with `raw.githubusercontent.com` URLs pinned to that commit. Never commit screenshots to a feature branch.
- Stop at an open PR. Don't merge or release unless you're asked to.
- Releases follow [docs/releasing.md](docs/releasing.md): a `CHANGELOG.md` section in its own PR, then `release.yml` dispatched from `main`.
- `.claude/workflows/` holds saved multi-agent workflows (`feature-build.js`, `release-notes.js`). Run one only when asked for it by name.
