package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/opnsense"
	"github.com/drudge/sable/internal/routers"
)

type testOPNsenseController struct {
	inventory      routers.Inventory
	inventoryError error
	plan           routers.Plan
	status         routers.Status
	credentials    opnsense.Credentials
	syncs          int
	forgotten      int
	previewedWith  config.OPNsense
	inventoriedFor config.OPNsense
}

func (controller *testOPNsenseController) Status() routers.Status { return controller.status }

func (controller *testOPNsenseController) SyncNow() { controller.syncs++ }

func (controller *testOPNsenseController) Preview(_ context.Context, settings config.OPNsense) (routers.Plan, error) {
	controller.previewedWith = settings
	return controller.plan, nil
}

func (controller *testOPNsenseController) Inventory(_ context.Context, settings config.OPNsense) (routers.Inventory, error) {
	controller.inventoriedFor = settings
	if controller.inventoryError != nil {
		return routers.Inventory{}, controller.inventoryError
	}
	return controller.inventory, nil
}

func (controller *testOPNsenseController) PutCredentials(_ context.Context, credentials opnsense.Credentials) error {
	controller.credentials = credentials
	return nil
}

func (controller *testOPNsenseController) StoredCredentials(context.Context) (opnsense.Credentials, bool) {
	return controller.credentials, controller.credentials.Configured()
}

func (controller *testOPNsenseController) ForgetCredentials(context.Context) error {
	controller.credentials = opnsense.Credentials{}
	controller.forgotten++
	return nil
}

func newOPNsenseTestServer(t *testing.T, controller *testOPNsenseController) (*Server, *editableTestConfiguration) {
	t.Helper()
	server, configuration := newIntegrationsTestServer(t, &testUniFiController{})
	server.SetOPNsenseController(controller)
	return server, configuration
}

func TestIntegrationsPageOffersOPNsenseSetup(t *testing.T) {
	t.Parallel()
	server, _ := newOPNsenseTestServer(t, &testOPNsenseController{})

	body := serveRequest(server, http.MethodGet, "/integrations").Body.String()
	for _, expected := range []string{`id="opnsense-card"`, "OPNsense Host Sync", "setup=opnsense", `id="unifi-card"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("integrations page does not contain %q", expected)
		}
	}

	setup := serveRequest(server, http.MethodGet, "/integrations?setup=opnsense").Body.String()
	for _, expected := range []string{`id="opnsense-setup-dialog"`, `name="api_key"`, `name="api_secret"`, "Firewall URL"} {
		if !strings.Contains(setup, expected) {
			t.Errorf("OPNsense setup does not contain %q", expected)
		}
	}
	if strings.Contains(setup, `name="site"`) {
		t.Error("the OPNsense wizard asks for a UniFi site")
	}
}

func TestOPNsenseWizardWalksFromConnectionToEnabled(t *testing.T) {
	t.Parallel()
	controller := &testOPNsenseController{
		inventory: testUniFiInventory(),
		plan: routers.Plan{
			Added:      []routers.PlanRecord{{Zone: "lan.example.test", Name: "printer", Type: "A", Value: "192.168.1.10"}},
			Publishing: []routers.PlanRecord{{Zone: "lan.example.test", Name: "printer", Type: "A", Value: "192.168.1.10"}},
			Hosts:      1,
		},
	}
	server, configuration := newOPNsenseTestServer(t, controller)

	connect := postIntegrations(server, "/ui/integrations/opnsense/wizard", url.Values{
		"wizard_step": {"connect"}, "controller_url": {"https://192.168.1.1/"},
		"api_key": {"opn-key"}, "api_secret": {"opn-secret"}, "tls_insecure": {"true"},
	})
	if connect.Code != http.StatusOK {
		t.Fatalf("connect step = %d %s", connect.Code, connect.Body.String())
	}
	if controller.credentials != (opnsense.Credentials{Key: "opn-key", Secret: "opn-secret"}) {
		t.Fatalf("connect step stored credentials %+v", controller.credentials)
	}
	if strings.Contains(connect.Body.String(), "opn-secret") || strings.Contains(connect.Body.String(), "opn-key") {
		t.Fatal("the wizard echoed the API key back into the page")
	}
	if controller.inventoriedFor.URL != "https://192.168.1.1" || !controller.inventoriedFor.Insecure {
		t.Fatalf("inventory read with %+v", controller.inventoriedFor)
	}
	for _, expected := range []string{"Default", "192.168.1.0/24", "Static DHCP mappings", "Active DHCP leases", "<small>Interfaces</small>"} {
		if !strings.Contains(connect.Body.String(), expected) {
			t.Errorf("interfaces step does not contain %q", expected)
		}
	}
	if !strings.Contains(connect.Body.String(), "Use OPNsense to find devices") {
		t.Error("the OPNsense wizard does not offer to find devices for Insights")
	}

	mapped := url.Values{
		"wizard_step": {"zones"}, "controller_url": {"https://192.168.1.1"}, "tls_insecure": {"true"},
		"interval": {"2m"}, "source_reservations": {"true"}, "network": {"net-lan"},
		"network_id_0": {"net-lan"}, "network_name_0": {"Default"}, "network_subnet_0": {"192.168.1.0/24"},
		"zone_0": {"lan.example.test"}, "template_0": {"{{host}}.{{zone}}"}, "ttl_0": {"300"},
	}
	review := postIntegrations(server, "/ui/integrations/opnsense/wizard", mapped)
	if review.Code != http.StatusOK {
		t.Fatalf("review step = %d %s", review.Code, review.Body.String())
	}
	if !strings.Contains(review.Body.String(), "printer.lan.example.test") {
		t.Errorf("review step does not show the planned record: %s", review.Body.String())
	}
	if controller.previewedWith.URL != "https://192.168.1.1" || len(controller.previewedWith.Networks) != 1 {
		t.Fatalf("preview received %+v", controller.previewedWith)
	}

	finish := mapped
	finish.Set("wizard_step", "review")
	enabled := postIntegrations(server, "/ui/integrations/opnsense/wizard", finish)
	if enabled.Code != http.StatusOK {
		t.Fatalf("finish step = %d %s", enabled.Code, enabled.Body.String())
	}
	saved := configuration.snapshot.Config
	if !saved.OPNsense.Enabled || saved.OPNsense.URL != "https://192.168.1.1" || len(saved.OPNsense.Networks) != 1 {
		t.Fatalf("saved OPNsense settings = %+v", saved.OPNsense)
	}
	if saved.UniFi.Enabled || saved.UniFi.ControllerURL != "" {
		t.Fatalf("finishing the OPNsense wizard touched UniFi: %+v", saved.UniFi)
	}
	if controller.syncs != 1 {
		t.Fatalf("finishing the wizard triggered %d syncs, want 1", controller.syncs)
	}
}

func TestOPNsenseWizardNeedsBothHalvesOfTheKey(t *testing.T) {
	t.Parallel()
	controller := &testOPNsenseController{inventory: testUniFiInventory()}
	server, _ := newOPNsenseTestServer(t, controller)

	response := postIntegrations(server, "/ui/integrations/opnsense/wizard", url.Values{
		"wizard_step": {"connect"}, "controller_url": {"https://192.168.1.1"}, "api_key": {"only-the-key"},
	})
	if response.Code == http.StatusOK && !strings.Contains(response.Body.String(), "its secret") {
		t.Fatalf("a key without its secret was accepted: %d", response.Code)
	}
	if controller.credentials.Configured() {
		t.Fatalf("stored a half pair %+v", controller.credentials)
	}
}

func TestOPNsenseWizardReportsRejectedKey(t *testing.T) {
	t.Parallel()
	controller := &testOPNsenseController{inventoryError: opnsense.ErrUnauthorized}
	server, _ := newOPNsenseTestServer(t, controller)

	response := postIntegrations(server, "/ui/integrations/opnsense/wizard", url.Values{
		"wizard_step": {"connect"}, "controller_url": {"https://192.168.1.1"},
		"api_key": {"wrong"}, "api_secret": {"wrong"},
	})
	if response.Code != http.StatusBadGateway {
		t.Fatalf("connect step = %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), "rejected this API key") {
		t.Fatalf("connect step body = %s", response.Body.String())
	}
}

func TestOPNsenseRemoveLeavesUniFiAlone(t *testing.T) {
	t.Parallel()
	controller := &testOPNsenseController{credentials: opnsense.Credentials{Key: "k", Secret: "s"}}
	server, configuration := newOPNsenseTestServer(t, controller)
	configuration.snapshot.Config.UniFi.Enabled = true
	configuration.snapshot.Config.UniFi.ControllerURL = "https://unifi.example.test"
	configuration.snapshot.Config.OPNsense = config.OPNsense{URL: "https://192.168.1.1"}
	configuration.snapshot.Config.OPNsense.Enabled = true

	response := postIntegrations(server, "/ui/integrations/opnsense/remove", url.Values{})
	if response.Code != http.StatusOK {
		t.Fatalf("remove = %d %s", response.Code, response.Body.String())
	}
	saved := configuration.snapshot.Config
	if saved.OPNsense.Enabled || saved.OPNsense.URL != "" {
		t.Fatalf("OPNsense still configured: %+v", saved.OPNsense)
	}
	if !saved.UniFi.Enabled || saved.UniFi.ControllerURL != "https://unifi.example.test" {
		t.Fatalf("removing OPNsense changed UniFi: %+v", saved.UniFi)
	}
	if controller.forgotten != 1 {
		t.Fatalf("forgot the key %d times, want 1", controller.forgotten)
	}
}

func TestUnknownRouterIsNotFound(t *testing.T) {
	t.Parallel()
	server, _ := newOPNsenseTestServer(t, &testOPNsenseController{})

	response := postIntegrations(server, "/ui/integrations/pfsense/sync", url.Values{})
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown router = %d", response.Code)
	}
}

func TestOPNsenseWizardCanOnlyFindDevices(t *testing.T) {
	t.Parallel()
	controller := &testOPNsenseController{inventory: testUniFiInventory(), plan: routers.Plan{Hosts: 1}}
	server, configuration := newOPNsenseTestServer(t, controller)
	form := url.Values{
		"wizard_step": {"networks"}, "controller_url": {"https://192.168.1.1"},
		"interval": {"2m"}, "sources_present": {"true"}, "source_reservations": {"true"}, "find_devices": {"true"},
	}
	controller.credentials = opnsense.Credentials{Key: "k", Secret: "s"}

	review := postIntegrations(server, "/ui/integrations/opnsense/wizard", form)
	if review.Code != http.StatusOK || !strings.Contains(review.Body.String(), "Enable Synchronization") {
		t.Fatalf("interfaces step with only find_devices = %d %s", review.Code, review.Body.String())
	}
	form.Set("wizard_step", "review")
	if response := postIntegrations(server, "/ui/integrations/opnsense/wizard", form); response.Code != http.StatusOK {
		t.Fatalf("finish = %d %s", response.Code, response.Body.String())
	}
	saved := configuration.snapshot.Config.OPNsense
	if !saved.Enabled || !saved.FindDevices || len(saved.Networks) != 0 || !saved.Runnable() {
		t.Fatalf("saved %+v", saved)
	}
}

// A key the firewall refuses must not replace the one the running sync uses.
func TestOPNsenseWizardKeepsTheWorkingKeyWhenANewOneIsRejected(t *testing.T) {
	t.Parallel()
	working := opnsense.Credentials{Key: "good-key", Secret: "good-secret"}
	controller := &testOPNsenseController{credentials: working, inventoryError: opnsense.ErrUnauthorized}
	server, _ := newOPNsenseTestServer(t, controller)

	response := postIntegrations(server, "/ui/integrations/opnsense/wizard", url.Values{
		"wizard_step": {"connect"}, "controller_url": {"https://192.168.1.1"},
		"api_key": {"good-key"}, "api_secret": {"typo"},
	})
	if response.Code != http.StatusBadGateway {
		t.Fatalf("connect step = %d", response.Code)
	}
	if controller.credentials != working {
		t.Fatalf("the rejected pair replaced the working one: %+v", controller.credentials)
	}
}

// On a first setup there is nothing to go back to, so a refused key is not
// kept either.
func TestOPNsenseWizardForgetsARejectedFirstKey(t *testing.T) {
	t.Parallel()
	controller := &testOPNsenseController{inventoryError: opnsense.ErrUnauthorized}
	server, _ := newOPNsenseTestServer(t, controller)

	postIntegrations(server, "/ui/integrations/opnsense/wizard", url.Values{
		"wizard_step": {"connect"}, "controller_url": {"https://192.168.1.1"},
		"api_key": {"wrong"}, "api_secret": {"wrong"},
	})
	if controller.credentials.Configured() || controller.forgotten != 1 {
		t.Fatalf("kept a refused first key: %+v (forgotten %d)", controller.credentials, controller.forgotten)
	}
}

// A replica never synchronizes itself, so its card says the primary does
// rather than waiting for a first sync that won't come.
func TestOPNsenseCardOnAReplicaNamesThePrimary(t *testing.T) {
	t.Parallel()
	controller := &testOPNsenseController{status: routers.Status{Enabled: true, Replica: true}}
	server, configuration := newOPNsenseTestServer(t, controller)
	configuration.snapshot.Config.OPNsense = config.OPNsense{URL: "https://192.168.1.1"}
	configuration.snapshot.Config.OPNsense.Enabled = true

	body := serveRequest(server, http.MethodGet, "/ui/integrations/opnsense/status").Body.String()
	if !strings.Contains(body, "The cluster primary synchronizes with the firewall") || strings.Contains(body, "Waiting for the first synchronization") {
		t.Fatalf("replica status panel = %s", body)
	}
}
