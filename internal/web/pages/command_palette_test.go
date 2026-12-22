package pages

import (
	"strings"
	"testing"
)

func TestCommandPaletteExposesKeyboardCombobox(t *testing.T) {
	t.Parallel()

	page := renderComponent(t, AppDocument(DashboardView{CanZones: true}, "Dashboard", "dashboard", Empty()))
	for _, expected := range []string{
		`id="command-palette"`, `data-command-palette`, `aria-labelledby="command-palette-title"`,
		`id="command-palette-input"`, `role="combobox"`, `aria-autocomplete="list"`,
		`id="command-palette-results"`, `role="listbox"`, `data-command-item`,
		`data-command-search-scope`, `data-command-search-back`, `data-command-search-modes`,
		`data-command-footer-search-mode`, `>←</kbd><kbd>→</kbd> Search by`,
		`role="radiogroup"`, `data-command-search-modes-label="DNS record type"`,
		`aria-keyshortcuts="Meta+K Control+K"`, `data-command-shortcut`,
		`id="command-action-query"`, `data-command-focus="#query-name"`, `data-command-search-submit="#dns-query-form"`,
	} {
		if !strings.Contains(page, expected) {
			t.Errorf("command palette markup does not contain %q", expected)
		}
	}
	if triggers := strings.Count(page, `data-command-open`); triggers != 2 {
		t.Errorf("command palette triggers = %d, want desktop and mobile triggers", triggers)
	}
}

func TestCommandPaletteRendersClusterQuickActionForCurrentState(t *testing.T) {
	t.Parallel()

	uninitialized := renderComponent(t, CommandPalette(DashboardView{CommandEntities: []CommandEntityView{{
		ID: "command-action-initialize-cluster", Label: "Initialize Cluster", Description: "Create a cluster with this server as primary", Icon: "server-crash", Kind: "Action",
		Route: "/cluster", Dialog: "initialize-cluster-dialog",
	}}}))
	for _, expected := range []string{`id="command-action-initialize-cluster"`, `icon-server-crash`, `data-command-route="/cluster"`, `data-command-dialog="initialize-cluster-dialog"`} {
		if !strings.Contains(uninitialized, expected) {
			t.Errorf("uninitialized palette does not contain %q", expected)
		}
	}

	primary := renderComponent(t, CommandPalette(DashboardView{CommandEntities: []CommandEntityView{
		{
			ID: "command-action-configure-node", Label: "Configure Node", Description: "Edit this node's cluster identity and HTTPS endpoint", Icon: "server-cog", Kind: "Action",
			Route: "/cluster", Dialog: "cluster-settings-dialog",
		},
		{
			ID: "command-action-add-replica", Label: "Add Replica", Description: "Create an enrollment token for a new replica", Icon: "server-plus", Kind: "Action",
			Route: "/cluster", Dialog: "enrollment-token-dialog",
		},
	}}))
	for _, expected := range []string{
		`id="command-action-configure-node"`, `icon-server-cog`, `data-command-dialog="cluster-settings-dialog"`,
		`id="command-action-add-replica"`, `icon-server-plus`, `data-command-route="/cluster"`, `data-command-dialog="enrollment-token-dialog"`,
	} {
		if !strings.Contains(primary, expected) {
			t.Errorf("primary palette does not contain %q", expected)
		}
	}
}

func TestCommandPaletteCommandsFollowPermissionsAndReplicaState(t *testing.T) {
	t.Parallel()

	fullAccess := DashboardView{
		SecurityEnabled: true,
		CanSettings:     true, CanWriteSettings: true,
		BackupsAvailable: true, CanCreateBackups: true, CanRestoreBackups: true, BackupPassphraseStored: true,
		CanAdministration: true, CanWriteUsers: true,
		CanZones: true, CanCreateZones: true,
		CanBlocking: true, CanWriteBlocking: true,
		BlockingEnabled: true, HasRemoteBlockLists: true,
		CanLogs: true, CanCluster: true,
		CanCheckUpdates: true,
	}
	page := renderComponent(t, CommandPalette(fullAccess))
	for _, expected := range []string{
		`id="command-page-zones"`, `id="command-page-query-logs"`, `id="command-page-block-lists"`, `data-command-href="/blocked?tab=lists"`,
		`id="command-action-query"`, `data-command-keywords="rdq resolve lookup dig nslookup"`,
		`id="command-action-add-zone"`, `id="command-action-import-zone"`, `id="command-action-import-catalog"`, `data-command-dialog="import-new-zone-dialog"`, `data-command-route="/zones/import-catalog"`, `data-command-dialog="catalog-import-dialog"`, `id="command-action-block-domain"`,
		`id="command-action-search-server-logs"`, `id="command-action-search-query-logs"`, `id="command-action-search-cache"`,
		`id="command-action-search-blocked"`, `data-command-focus="[data-domain-search=domains]"`,
		`id="command-action-search-allowed"`, `data-command-focus="[data-domain-search=allowed]"`,
		`id="command-action-search-devices"`, `data-command-route="/insights?tab=devices" data-command-focus="[data-device-search]"`,
		`id="command-action-search-apps"`, `data-command-route="/insights?tab=apps" data-command-focus="[data-app-search]"`,
		`data-command-search-modes-label="Search query logs by"`, `data-command-keywords="sql dns history client response filters ip address"`,
		`data-command-search-modes-config=`, `data-command-search-submit="#dns-query-form"`,
		`data-command-focus="#cache-browser-dialog [data-cache-search]"`, `data-command-search-prompt="Search cached domains…"`,
		`data-command-search="true"`, `data-command-search-param="search"`, `data-command-search-param="name"`,
		`id="command-action-pause-blocking-5"`,
		`id="command-action-pause-blocking-15"`, `id="command-action-pause-blocking-30"`,
		`id="command-action-pause-blocking-60"`, `id="command-action-resume-blocking"`,
		`id="command-action-update-block-lists"`, `data-command-post="/ui/blocking/lists/update"`,
		`id="command-action-backup-now"`, `data-command-post="/ui/backup/run"`, `data-command-route-after="/settings?tab=backup"`,
		`id="command-action-backup-different-passphrase"`, `data-command-dialog="run-local-backup-dialog"`,
		`id="command-action-restore-backup"`, `data-command-dialog="upload-backup-restore-dialog"`,
		`id="command-settings-title"`, `>Settings</h3>`, `id="command-settings-protocols"`, `data-command-href="/settings?tab=protocols"`,
		`id="command-settings-backup"`, `data-command-href="/settings?tab=backup"`, `>Settings</span>`,
		`id="command-action-check-updates"`, `data-command-post="/ui/updates/command-check"`,
		`id="command-action-flush-cache"`, `id="command-action-create-token"`,
		`id="command-action-add-user"`, `id="command-action-add-group"`,
	} {
		if !strings.Contains(page, expected) {
			t.Errorf("full-access command palette does not contain %q", expected)
		}
	}
	withoutStoredPassphrase := fullAccess
	withoutStoredPassphrase.BackupPassphraseStored = false
	withoutStored := renderComponent(t, CommandPalette(withoutStoredPassphrase))
	if !strings.Contains(withoutStored, `id="command-action-backup-now"`) || !strings.Contains(withoutStored, `data-command-dialog="run-local-backup-dialog"`) {
		t.Fatal("backup now should prompt when no configured passphrase is stored")
	}
	if strings.Contains(withoutStored, `id="command-action-backup-different-passphrase"`) {
		t.Fatal("different-passphrase backup action should only appear when a configured passphrase exists")
	}
	for _, tab := range []string{"general", "web-service", "protocols", "tsig", "recursion", "cache", "blocking", "logging", "backup"} {
		for _, expected := range []string{`id="command-settings-` + tab + `"`, `data-command-href="/settings?tab=` + tab + `"`} {
			if !strings.Contains(page, expected) {
				t.Errorf("full-access command palette does not contain settings shortcut %q", expected)
			}
		}
	}
	searchGroup := strings.Index(page, `id="command-search-title"`)
	dnsQuery := strings.Index(page, `id="command-action-query"`)
	quickActions := strings.Index(page, `id="command-actions-title"`)
	if searchGroup < 0 || dnsQuery < searchGroup || quickActions < dnsQuery {
		t.Fatal("Run DNS Query is not rendered in Search actions")
	}
	fullAccess.ControlPlaneReadOnly = true
	replica := renderComponent(t, CommandPalette(fullAccess))
	for _, forbidden := range []string{
		`id="command-action-add-zone"`, `id="command-action-import-zone"`, `id="command-action-import-catalog"`, `id="command-action-block-domain"`,
		`id="command-action-pause-blocking-5"`, `id="command-action-resume-blocking"`, `id="command-action-update-block-lists"`,
		`id="command-action-create-token"`, `id="command-action-add-user"`,
	} {
		if strings.Contains(replica, forbidden) {
			t.Errorf("replica command palette unexpectedly contains %q", forbidden)
		}
	}
	for _, local := range []string{`id="command-action-query"`, `id="command-action-browse-cache"`, `id="command-action-flush-cache"`} {
		if !strings.Contains(replica, local) {
			t.Errorf("replica command palette lost node-local action %q", local)
		}
	}

	restricted := renderComponent(t, CommandPalette(DashboardView{}))
	for _, forbidden := range []string{`id="command-action-import-catalog"`, `id="command-page-zones"`, `id="command-page-settings"`, `id="command-settings-title"`, `id="command-action-check-updates"`, `id="command-page-administration"`, `id="command-action-search-devices"`} {
		if strings.Contains(restricted, forbidden) {
			t.Errorf("restricted command palette unexpectedly contains %q", forbidden)
		}
	}
}

func TestDNSClientAcceptsCommandPaletteQueryDefaults(t *testing.T) {
	t.Parallel()

	page := renderComponent(t, DNSClientContent(DNSClientPageView{QueryName: "mail.example.test", RecordType: "MX"}))
	for _, expected := range []string{`id="query-name"`, `name="name"`, `value="mail.example.test"`, `<option selected>MX</option>`, `class="styled-select-chevron" aria-hidden="true"`} {
		if !strings.Contains(page, expected) {
			t.Errorf("DNS client command defaults do not contain %q", expected)
		}
	}
}

func TestCommandPaletteRendersSearchableEntities(t *testing.T) {
	t.Parallel()

	page := renderComponent(t, CommandPalette(DashboardView{CanSettings: true, CommandEntities: []CommandEntityView{
		{ID: "command-zone-penree", Label: "penree.net", Description: "Primary DNS zone", Icon: "globe", Kind: "Zone", Keywords: "dns zone primary", Href: "/zones/penree.net"},
		{ID: "command-zone-search-penree", Label: "Search in penree.net", Description: "Filter records in this zone", Icon: "search", Kind: "Search", Keywords: "dns records", Route: "/zones/penree.net", Focus: "[data-record-search]", SearchPrompt: "Search records in penree.net…"},
		{ID: "command-integration-unifi", Label: "Edit UniFi Setup", Description: "Edit controller and network mappings", Icon: "wifi-sync", Kind: "Integration", Keywords: "unifi", Href: "/integrations?setup=unifi"},
		{ID: "command-integration-dynamic-dns", Label: "Edit Dynamic DNS Setup", Description: "Configure providers and public names", Icon: "cloud-sync", Kind: "Integration", Keywords: "dynamic dns ddns", Href: "/integrations?setup=dynamic-dns"},
		{ID: "command-zone-history-penree", Label: "View history for penree.net", Description: "Review zone revisions", Icon: "clock", Kind: "Action", Keywords: "change control rollback", Route: "/zones/penree.net", Dialog: "zone-history-dialog"},
	}}))
	for _, expected := range []string{
		`id="command-zones-title"`, `>Zones</h3>`, `id="command-search-title"`, `>Search actions</h3>`,
		`id="command-integrations-title"`, `>Integrations</h3>`, `data-command-label="penree.net"`,
		`data-command-label="Integrations"`, `>Dynamic DNS, UniFi, OPNsense, and single sign-on</small>`,
		`data-command-keywords="dynamic dns ddns unifi opnsense sso oidc"`,
		`data-command-href="/zones/penree.net"`, `>Zone</span>`,
		`data-command-label="Search in penree.net"`, `data-command-route="/zones/penree.net"`,
		`data-command-focus="[data-record-search]"`, `data-command-search="true"`,
		`data-command-search-prompt="Search records in penree.net…"`, `>Search</span>`,
		`data-command-label="Edit UniFi Setup"`, `data-command-href="/integrations?setup=unifi"`, `>Integration</span>`,
		`data-command-label="Edit Dynamic DNS Setup"`, `data-command-href="/integrations?setup=dynamic-dns"`,
		`data-command-label="View history for penree.net"`, `data-command-route="/zones/penree.net"`,
		`data-command-dialog="zone-history-dialog"`, `data-command-keywords="change control rollback"`, `>Action</span>`,
	} {
		if !strings.Contains(page, expected) {
			t.Errorf("entity command palette does not contain %q", expected)
		}
	}
	if strings.Contains(page, `>Sable</h3>`) {
		t.Error("entity command palette still contains the catch-all Sable group")
	}
}
