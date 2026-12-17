package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/drudge/sable/internal/auth"
	"github.com/drudge/sable/internal/config"
)

func TestDHCPConsoleListsScopes(t *testing.T) {
	t.Parallel()
	server, _, _ := newDHCPConsoleServer(t)
	response := dhcpConsoleRequest(t, server, http.MethodGet, "/dhcp?tab=scopes", nil)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("GET /dhcp?tab=scopes = %d: %s", response.Code, body)
	}
	for _, want := range []string{`data-isotope-panel="scopes"`, "192.0.2.0/24", "192.0.2.100 – 192.0.2.199", "home.test",
		`data-dialog-open="dhcp-add-scope"`, `id="dhcp-scope-lan"`} {
		if !strings.Contains(body, want) {
			t.Errorf("Scopes tab lacks %q", want)
		}
	}
}

func TestDHCPConsoleEditsScopes(t *testing.T) {
	t.Parallel()
	server, configuration, _ := newDHCPConsoleServer(t)
	configuration.snapshot.Config.DHCP.Scopes[0].NTP = []string{"192.0.2.5"}

	form := url.Values{"new": {"1"}, "id": {"guest"}, "name": {"Guest"}, "subnet": {"198.51.100.0/24"},
		"range_start": {"198.51.100.50"}, "range_end": {"198.51.100.150"}, "router": {"198.51.100.1"},
		"dns": {"198.51.100.2, 198.51.100.3"}, "domain": {"guest.test"}, "lease": {"12h"}}
	response := dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes", form)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Saved scope Guest") {
		t.Fatalf("add scope = %d: %s", response.Code, response.Body.String())
	}
	scopes := configuration.snapshot.Config.DHCP.Scopes
	if len(scopes) != 2 {
		t.Fatalf("scopes after add = %+v", scopes)
	}
	guest := scopes[1]
	if guest.ID != "guest" || guest.Lease.Duration != 12*time.Hour || len(guest.DNS) != 2 || guest.DNS[1] != "198.51.100.3" ||
		len(guest.Ranges) != 1 || guest.Ranges[0] != (config.DHCPRange{Start: "198.51.100.50", End: "198.51.100.150"}) {
		t.Fatalf("added scope = %+v", guest)
	}

	edit := url.Values{"id": {"lan"}, "name": {"Home"}, "subnet": {"192.0.2.0/24"}, "range_start": {"192.0.2.100"},
		"range_end": {"192.0.2.149"}, "router": {"192.0.2.1"}, "domain": {"home.test"}}
	response = dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes", edit)
	if response.Code != http.StatusOK {
		t.Fatalf("edit scope = %d: %s", response.Code, response.Body.String())
	}
	lan := configuration.snapshot.Config.DHCP.Scopes[0]
	if lan.Name != "Home" || lan.Ranges[0].End != "192.0.2.149" || len(lan.Reservations) != 1 || len(lan.NTP) != 1 {
		t.Fatalf("edit must change the form's fields and keep the rest (reservations, NTP): %+v", lan)
	}

	edit.Set("range_end", "10.0.0.1")
	response = dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes", edit)
	if body := response.Body.String(); response.Code != http.StatusUnprocessableEntity || !strings.Contains(body, "toast-error") ||
		strings.Contains(body, "dhcp.scopes[") {
		t.Fatalf("a range outside the subnet = %d, want a refusal in the form's words: %s", response.Code, body)
	}

	add := url.Values{"new": {"1"}, "id": {"lan"}, "name": {"Again"}, "subnet": {"203.0.113.0/24"}}
	response = dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes", add)
	if response.Code != http.StatusUnprocessableEntity || configuration.snapshot.Config.DHCP.Scopes[0].Name != "Home" {
		t.Fatalf("adding over an existing scope ID = %d, scope %+v", response.Code, configuration.snapshot.Config.DHCP.Scopes[0])
	}

	response = dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes/delete", url.Values{"id": {"guest"}})
	if response.Code != http.StatusOK || len(configuration.snapshot.Config.DHCP.Scopes) != 1 {
		t.Fatalf("delete scope = %d, scopes %+v", response.Code, configuration.snapshot.Config.DHCP.Scopes)
	}
}

func TestDHCPConsoleTurnsTheServerOnAndOff(t *testing.T) {
	t.Parallel()
	server, configuration, _ := newDHCPConsoleServer(t)
	response := dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/enabled", url.Values{"enabled": {"false"}})
	if response.Code != http.StatusOK || configuration.snapshot.Config.DHCP.Enabled || !strings.Contains(response.Body.String(), "Turned DHCP off") {
		t.Fatalf("turn off = %d, enabled %v: %s", response.Code, configuration.snapshot.Config.DHCP.Enabled, response.Body.String())
	}
	if body := response.Body.String(); !strings.Contains(body, "Turn On") || strings.Contains(body, "Turn Off") {
		t.Errorf("an off server's page lacks the Turn On button")
	}
	response = dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/enabled", url.Values{"enabled": {"true"}})
	if response.Code != http.StatusOK || !configuration.snapshot.Config.DHCP.Enabled {
		t.Fatalf("turn on = %d, enabled %v: %s", response.Code, configuration.snapshot.Config.DHCP.Enabled, response.Body.String())
	}
}

// TestDHCPServiceOperatorCannotTurnTheServerOff: turning DHCP on hands out
// every scope's router and resolvers, so it needs settings.write like the
// rest of [dhcp] (D47); the built-in Operator has only dhcp.write.
func TestDHCPServiceOperatorCannotTurnTheServerOff(t *testing.T) {
	t.Parallel()
	server, configuration, _ := newDHCPTestServer(t)
	operator := actor{principal: auth.Principal{UserID: 12, Username: "dhcp-operator", Permissions: builtInRolePermissions("Operator")}}
	if err := server.dhcpService().SetEnabled(t.Context(), operator, false, false); err == nil || !configuration.snapshot.Config.DHCP.Enabled {
		t.Fatalf("Operator SetEnabled(false) = %v, enabled %v; want refused and still on", err, configuration.snapshot.Config.DHCP.Enabled)
	}
	admin := actor{principal: auth.Principal{UserID: 1, Username: "admin", Permissions: builtInRolePermissions("Administrator")}}
	if err := server.dhcpService().SetEnabled(t.Context(), admin, false, false); err != nil || configuration.snapshot.Config.DHCP.Enabled {
		t.Fatalf("Administrator SetEnabled(false) = %v, enabled %v", err, configuration.snapshot.Config.DHCP.Enabled)
	}
}

// An add whose form leaves the ID empty gets one made from the name, with a
// number after it when another scope has it.
func TestDHCPConsoleAddMakesTheIDFromTheName(t *testing.T) {
	t.Parallel()
	server, configuration, _ := newDHCPConsoleServer(t)
	for _, test := range []struct{ name, network, id string }{
		{"Guest Wi-Fi", "198.51.100.", "guest-wi-fi"},
		{"LAN", "203.0.113.", "lan-2"},
	} {
		form := url.Values{"new": {"1"}, "id": {""}, "name": {test.name}, "subnet": {test.network + "0/24"},
			"range_start": {test.network + "100"}, "range_end": {test.network + "199"}}
		response := dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes", form)
		if response.Code != http.StatusOK {
			t.Fatalf("add %s = %d: %s", test.name, response.Code, response.Body.String())
		}
		scopes := configuration.snapshot.Config.DHCP.Scopes
		if added := scopes[len(scopes)-1]; added.ID != test.id || added.Name != test.name {
			t.Fatalf("add %s made scope %q, want %q", test.name, added.ID, test.id)
		}
	}
}

func TestDHCPConsoleSavesAndClearsBootOverrides(t *testing.T) {
	t.Parallel()
	server, configuration, _ := newDHCPConsoleServer(t)

	// Saving all boot overrides stores them and re-renders them in the scope dialog.
	form := url.Values{
		"id": {"lan"}, "name": {"LAN"}, "subnet": {"192.0.2.0/24"},
		"range_start": {"192.0.2.100"}, "range_end": {"192.0.2.199"},
		"router": {"192.0.2.1"}, "domain": {"home.test"},
		"boot_next_server": {"192.0.2.5"}, "boot_server_name": {"tftp.home.test"},
		"boot_file": {"undionly.kpxe"}, "boot_uefi_file": {"ipxe.efi"},
		"boot_uefi_arm64_file": {"ipxe-arm64.efi"}, "boot_ipxe_file": {"http://192.0.2.5/boot.ipxe"},
	}
	response := dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes", form)
	if response.Code != http.StatusOK {
		t.Fatalf("save boot overrides = %d: %s", response.Code, response.Body.String())
	}
	boot := configuration.snapshot.Config.DHCP.Scopes[0].Boot
	if boot == nil || boot.NextServer != "192.0.2.5" || boot.ServerName != "tftp.home.test" ||
		boot.File != "undionly.kpxe" || boot.UEFIFile != "ipxe.efi" ||
		boot.UEFIARM64File != "ipxe-arm64.efi" || boot.IPXEFile != "http://192.0.2.5/boot.ipxe" {
		t.Fatalf("saved boot = %+v", boot)
	}
	body := dhcpConsoleRequest(t, server, http.MethodGet, "/dhcp?tab=scopes", nil).Body.String()
	for _, want := range []string{`name="boot_uefi_file"`, `value="ipxe.efi"`, `name="boot_uefi_arm64_file"`, `value="ipxe-arm64.efi"`, `name="boot_ipxe_file"`, `value="http://192.0.2.5/boot.ipxe"`} {
		if !strings.Contains(body, want) {
			t.Errorf("scope dialog lacks %q", want)
		}
	}

	// Overlong boot override is refused in plain dialog terms.
	tooLong := url.Values{}
	for k, v := range form {
		tooLong[k] = append([]string(nil), v...)
	}
	tooLong.Set("boot_uefi_file", strings.Repeat("x", 128))
	refused := dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes", tooLong)
	if refused.Code != http.StatusUnprocessableEntity || !strings.Contains(refused.Body.String(), "The UEFI boot file must be at most 127 bytes") {
		t.Fatalf("overlong uefi_file = %d: %s", refused.Code, refused.Body.String())
	}

	// Clearing every boot input removes the boot table.
	for _, key := range []string{"boot_next_server", "boot_server_name", "boot_file", "boot_uefi_file", "boot_uefi_arm64_file", "boot_ipxe_file"} {
		form.Set(key, "")
	}
	cleared := dhcpConsoleRequest(t, server, http.MethodPost, "/ui/dhcp/scopes", form)
	if cleared.Code != http.StatusOK || configuration.snapshot.Config.DHCP.Scopes[0].Boot != nil {
		t.Fatalf("clear boot = %d, boot = %+v", cleared.Code, configuration.snapshot.Config.DHCP.Scopes[0].Boot)
	}
}

// The PXE settings live in the dialog's one Advanced Options block, grouped
// under Boot Server and Boot Files headings, not in a second collapsible.
func TestDHCPConsoleScopeDialogGroupsBootFieldsInAdvancedOptions(t *testing.T) {
	t.Parallel()
	server, _, _ := newDHCPConsoleServer(t)
	body := dhcpConsoleRequest(t, server, http.MethodGet, "/dhcp?tab=scopes", nil).Body.String()
	for _, id := range []string{`id="dhcp-add-scope"`, `id="dhcp-scope-lan"`} {
		start := strings.Index(body, id)
		if start < 0 {
			t.Fatalf("page lacks dialog %s", id)
		}
		dialog := body[start:]
		dialog = dialog[:strings.Index(dialog, "</dialog>")]
		if got := strings.Count(dialog, "<details"); got != 1 {
			t.Errorf("%s has %d collapsibles, want only Advanced Options", id, got)
		}
		advanced := dialog[strings.Index(dialog, "<details"):strings.Index(dialog, "</details>")]
		last := 0
		for _, want := range []string{"Advanced Options", `<h3>Boot Server</h3>`, `name="boot_next_server"`, `name="boot_server_name"`,
			`<h3>Boot Files</h3>`, `name="boot_file"`, `name="boot_ipxe_file"`, `name="boot_uefi_file"`, `name="boot_uefi_arm64_file"`} {
			at := strings.Index(advanced, want)
			if at < last {
				t.Errorf("%s Advanced Options lacks %q after the fields before it", id, want)
				continue
			}
			last = at
		}
	}
}
