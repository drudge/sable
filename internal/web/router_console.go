package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/dnsname"
	"github.com/drudge/sable/internal/durationfmt"
	"github.com/drudge/sable/internal/opnsense"
	"github.com/drudge/sable/internal/routers"
	"github.com/drudge/sable/internal/unifi"
	"github.com/drudge/sable/internal/web/pages"
	"github.com/drudge/sable/internal/zone"
)

// routerController is the console's view of one router's host synchronizer,
// for settings S and credentials C.
type routerController[S any, C any] interface {
	Status() routers.Status
	SyncNow()
	Preview(context.Context, S) (routers.Plan, error)
	Inventory(context.Context, S) (routers.Inventory, error)
	PutCredentials(context.Context, C) error
	StoredCredentials(context.Context) (C, bool)
	ForgetCredentials(context.Context) error
}

// unifiController is the console's view of the UniFi host synchronizer.
type unifiController = routerController[config.UniFi, unifi.Credentials]

// opnsenseController is the console's view of the OPNsense host synchronizer.
type opnsenseController = routerController[config.OPNsense, opnsense.Credentials]

// SetUniFiController attaches the UniFi host synchronizer to the console.
func (server *Server) SetUniFiController(controller unifiController) {
	server.unifi = controller
}

// SetOPNsenseController attaches the OPNsense host synchronizer to the
// console.
func (server *Server) SetOPNsenseController(controller opnsenseController) {
	server.opnsense = controller
}

// routerSection is what the card and wizard show of a router's settings.
type routerSection struct {
	config.RouterSync
	URL  string
	Site string
}

// routerAdapter is what differs between routers once the console has the
// wizard's answers: where their settings live, how they sign in, and how a
// failure reads.
type routerAdapter interface {
	Status() routers.Status
	SyncNow()
	ForgetCredentials(context.Context) error
	section(config.Config) routerSection
	// credentials reports whether credentials are stored, and for UniFi
	// which kind and the account's username.
	credentials(context.Context) (configured bool, authMode, username string)
	// saveCredentials seals what the connection step posted, keeping a stored
	// secret the operator left blank.
	saveCredentials(*http.Request, pages.RouterWizardView) error
	// keepCredentials remembers the stored credentials and returns a function
	// that puts them back, or forgets them when none were stored.
	keepCredentials(context.Context) func(context.Context) error
	inventory(context.Context, pages.RouterWizardView) (routers.Inventory, error)
	preview(context.Context, pages.RouterWizardView, config.RouterSync) (routers.Plan, error)
	validate(pages.RouterWizardView, config.RouterSync) error
	// store writes the wizard's settings into a configuration.
	store(*config.Config, pages.RouterWizardView, config.RouterSync)
	// reset forgets the router in a configuration.
	reset(*config.Config)
	connectionMessage(error) string
}

// routerConsole pairs a router's adapter with what it is called and the
// source its records carry.
type routerConsole struct {
	kind    pages.RouterKind
	source  string
	adapter routerAdapter
}

// routerConsoles lists the routers this node can synchronize, in the order
// their cards appear.
func (server *Server) routerConsoles() []routerConsole {
	consoles := make([]routerConsole, 0, 2)
	if server.unifi != nil {
		consoles = append(consoles, routerConsole{kind: pages.UniFiRouter, source: zone.SourceUniFi, adapter: unifiAdapter{server.unifi}})
	} else {
		consoles = append(consoles, routerConsole{kind: pages.UniFiRouter, source: zone.SourceUniFi})
	}
	if server.opnsense != nil {
		consoles = append(consoles, routerConsole{kind: pages.OPNsenseRouter, source: zone.SourceOPNsense, adapter: opnsenseAdapter{server.opnsense}})
	} else {
		consoles = append(consoles, routerConsole{kind: pages.OPNsenseRouter, source: zone.SourceOPNsense})
	}
	return consoles
}

// routerFor finds the router a console route names.
func (server *Server) routerFor(request *http.Request) (routerConsole, bool) {
	key := request.PathValue("router")
	for _, integration := range server.routerConsoles() {
		if integration.kind.Key == key {
			return integration, true
		}
	}
	return routerConsole{}, false
}

// routerView picks a router's card out of the page view.
func routerView(view *pages.IntegrationsPageView, kind pages.RouterKind) *pages.RouterAppView {
	if kind.Key == pages.OPNsenseRouter.Key {
		return &view.OPNsense
	}
	return &view.UniFi
}

// routerSection reads a router's settings, or empty ones when this node runs
// no synchronizer for it.
func (integration routerConsole) section(configuration config.Config) routerSection {
	switch integration.kind.Key {
	case pages.OPNsenseRouter.Key:
		return opnsenseAdapter{}.section(configuration)
	default:
		return unifiAdapter{}.section(configuration)
	}
}

func (server *Server) routerAppView(request *http.Request, integration routerConsole, display pages.TimeDisplay) pages.RouterAppView {
	settings := integration.section(server.config.Current().Config)
	view := pages.RouterAppView{
		Kind:             integration.kind,
		Available:        integration.adapter != nil,
		Configured:       len(settings.Networks) > 0,
		Enabled:          settings.Enabled,
		URL:              settings.URL,
		Site:             settings.Site,
		Interval:         settings.Interval.String(),
		SyncReservations: settings.SyncsReservations(),
		SyncActive:       settings.SyncsActiveClients(),
		CAFile:           settings.CAFile,
		Insecure:         settings.Insecure,
		Mappings:         routerMappingViews(settings.RouterSync, routers.Status{}),
	}
	if integration.adapter == nil {
		return view
	}
	view.CredentialsConfigured, view.AuthMode, view.Username = integration.adapter.credentials(request.Context())
	status := integration.adapter.Status()
	view.Status = routerStatusView(status, display)
	view.Mappings = routerMappingViews(settings.RouterSync, status)
	return view
}

// routerMappingViews renders the mapped networks. Host counts come from the
// last synchronization, so before one has run they are unknown rather than
// zero and the table says so instead of claiming an empty network.
func routerMappingViews(settings config.RouterSync, status routers.Status) []pages.RouterMappingView {
	hosts := status.HostsByNetwork
	mappings := make([]pages.RouterMappingView, 0, len(settings.Networks))
	for _, network := range settings.Networks {
		mappings = append(mappings, pages.RouterMappingView{
			ID: network.ID, Name: network.DisplayName(), Zone: network.Zone,
			Template: network.HostnameTemplate, TTL: network.TTL,
			Reverse: network.Reverse, Enabled: network.Enabled,
			Hosts: hosts[network.ID], HostsKnown: hosts != nil,
			Missing: network.Enabled && slices.Contains(status.MissingNetworks, network.ID),
			Preview: routerPreviewName(network.HostnameTemplate, network.DisplayName(), network.Zone),
		})
	}
	return mappings
}

// routerPreviewName renders a sample fully qualified name so the operator
// can see the effect of a template before saving it.
func routerPreviewName(template, network, zoneName string) string {
	parsed, err := routers.ParseTemplate(template)
	if err != nil {
		return ""
	}
	preview, err := parsed.Render("macbook-pro", network, zoneName)
	if err != nil {
		return ""
	}
	return preview
}

func routerStatusView(status routers.Status, display pages.TimeDisplay) pages.RouterStatusView {
	view := pages.RouterStatusView{
		Running: status.Running, Replica: status.Replica, LastError: sentenceCase(status.LastError), Hosts: status.Hosts,
		Added: status.Added, Updated: status.Updated, Removed: status.Removed,
		ZonesCreated: status.ZonesCreated, Skipped: status.Skipped,
	}
	if !status.LastSuccess.IsZero() {
		view.LastSuccess = pages.FormatShortDateTime(status.LastSuccess, display, true)
	}
	if !status.NextAttempt.IsZero() {
		view.NextAttempt = pages.FormatShortDateTime(status.NextAttempt, display, true)
	}
	if status.Duration > 0 {
		view.Duration = status.Duration.Round(time.Millisecond).String()
	}
	return view
}

func (server *Server) routerStatusPanel(writer http.ResponseWriter, request *http.Request) {
	integration, ok := server.routerFor(request)
	if !ok {
		http.NotFound(writer, request)
		return
	}
	full := server.integrationsView(request, "", "")
	view := *routerView(&full, integration.kind)
	if !server.render(writer, request, pages.RouterStatusPanel(view)) {
		return
	}
	// The action row and the mapping table live outside the polled fragment, so
	// they ride along as out-of-band swaps to keep Sync Now and the per-network
	// host counts in step with the run state.
	if !server.render(writer, request, pages.RouterCardActions(view, true)) {
		return
	}
	server.render(writer, request, pages.RouterMappingTable(view, true))
}

// requireRouter finds the route's router and its running synchronizer, or
// answers for it.
func (server *Server) requireRouter(writer http.ResponseWriter, request *http.Request) (routerConsole, bool) {
	integration, ok := server.routerFor(request)
	if !ok {
		http.NotFound(writer, request)
		return routerConsole{}, false
	}
	if integration.adapter == nil {
		server.renderIntegrationsMutation(writer, request, http.StatusNotImplemented, "", "The "+integration.kind.Name+" synchronizer is unavailable.")
		return routerConsole{}, false
	}
	return integration, true
}

func (server *Server) syncRouterNow(writer http.ResponseWriter, request *http.Request) {
	integration, ok := server.requireRouter(writer, request)
	if !ok {
		return
	}
	name := integration.kind.Name
	if !routerRunnable(integration, server.config.Current().Config) {
		server.renderIntegrationsMutation(writer, request, http.StatusUnprocessableEntity, "", "Finish "+name+" setup before running a synchronization.")
		return
	}
	integration.adapter.SyncNow()
	server.recordControlPlaneAudit(request, "integrations."+integration.kind.Key+".sync", "requested an immediate "+name+" synchronization")
	server.renderIntegrationsMutation(writer, request, http.StatusOK, "Synchronization started.", "")
}

func routerRunnable(integration routerConsole, configuration config.Config) bool {
	if integration.kind.Key == pages.OPNsenseRouter.Key {
		return configuration.OPNsense.Runnable()
	}
	return configuration.UniFi.Runnable()
}

func (server *Server) setRouterEnabled(writer http.ResponseWriter, request *http.Request) {
	integration, ok := server.routerFor(request)
	if !ok {
		http.NotFound(writer, request)
		return
	}
	if err := request.ParseForm(); err != nil {
		server.renderIntegrationsMutation(writer, request, http.StatusBadRequest, "", "Invalid request.")
		return
	}
	enabled := request.FormValue("enabled") == "true"
	editor, ok := server.config.(settingsEditor)
	if !ok {
		server.renderIntegrationsMutation(writer, request, http.StatusNotImplemented, "", "Settings are read-only.")
		return
	}
	if err := editor.Update(request.Context(), func(candidate *config.Config) error {
		if integration.kind.Key == pages.OPNsenseRouter.Key {
			candidate.OPNsense.Enabled = enabled
		} else {
			candidate.UniFi.Enabled = enabled
		}
		return nil
	}); err != nil {
		server.renderIntegrationsMutation(writer, request, http.StatusUnprocessableEntity, "", err.Error())
		return
	}
	key, name := integration.kind.Key, integration.kind.Name
	action, message := "integrations."+key+".disable", name+" synchronization paused. Existing records were left in place."
	if enabled {
		action, message = "integrations."+key+".enable", name+" synchronization resumed."
		if integration.adapter != nil {
			integration.adapter.SyncNow()
		}
	}
	server.recordControlPlaneAudit(request, action, message)
	server.renderIntegrationsMutation(writer, request, http.StatusOK, message, "")
}

// removeRouter resets the integration: the configuration, the stored
// credentials, and every record the synchronizer published. Zones it created
// are left alone because they may also hold hand-authored records.
func (server *Server) removeRouter(writer http.ResponseWriter, request *http.Request) {
	integration, ok := server.requireRouter(writer, request)
	if !ok {
		return
	}
	editor, ok := server.config.(settingsEditor)
	if !ok {
		server.renderIntegrationsMutation(writer, request, http.StatusNotImplemented, "", "Settings are read-only.")
		return
	}
	if err := editor.Update(request.Context(), func(candidate *config.Config) error {
		integration.adapter.reset(candidate)
		return nil
	}); err != nil {
		server.renderIntegrationsMutation(writer, request, http.StatusUnprocessableEntity, "", err.Error())
		return
	}
	removed, err := server.removeSourcedRecords(request, integration.source)
	if err != nil {
		server.renderIntegrationsMutation(writer, request, http.StatusUnprocessableEntity, "", err.Error())
		return
	}
	name := integration.kind.Name
	if err := integration.adapter.ForgetCredentials(request.Context()); err != nil {
		server.logger.Warn("clear "+name+" credentials", "error", err)
	}
	server.recordControlPlaneAudit(request, "integrations."+integration.kind.Key+".remove",
		fmt.Sprintf("removed the %s integration and %d published records", name, removed))
	server.renderIntegrationsMutation(writer, request, http.StatusOK,
		fmt.Sprintf("%s integration removed. %d published records were deleted.", name, removed), "")
}

// routerSyncFromWizard turns the wizard's accumulated choices into the
// settings every router shares. Passing nil networks yields connection-only
// settings, which is all the discovery steps need.
func routerSyncFromWizard(wizard pages.RouterWizardView, networks []pages.RouterWizardNetworkView) config.RouterSync {
	settings := config.RouterSync{
		CAFile:      wizard.CAFile,
		Insecure:    wizard.Insecure,
		Interval:    config.Duration{Duration: 2 * time.Minute},
		FindDevices: wizard.FindDevices && wizard.Kind.FindsDevices,
	}
	if parsed, err := durationfmt.Parse(wizard.Interval); err == nil && parsed > 0 {
		settings.Interval = config.Duration{Duration: parsed}
	}
	if timeout, err := routerWizardTimeout(wizard); err == nil {
		settings.Timeout = config.Duration{Duration: timeout}
	}
	if wizard.SyncReservations {
		settings.Sources = append(settings.Sources, "reservations")
	}
	if wizard.SyncActive {
		settings.Sources = append(settings.Sources, "active")
	}
	for _, network := range networks {
		template := network.Template
		if template == "" {
			template = routers.DefaultHostnameTemplate
		}
		settings.Networks = append(settings.Networks, config.RouterNetwork{
			ID: network.ID, Name: network.Name, Zone: normalizeZoneName(network.Zone),
			HostnameTemplate: template, TTL: network.TTL, Reverse: network.Reverse, Enabled: true,
		})
	}
	return settings
}

// Wizard.

func (server *Server) newRouterWizard(request *http.Request, integration routerConsole) pages.RouterWizardView {
	settings := integration.section(server.config.Current().Config)
	wizard := pages.RouterWizardView{
		Kind: integration.kind, Open: true, Step: pages.RouterStepConnect,
		URL: settings.URL, Site: settings.Site,
		Interval: settings.Interval.String(), CAFile: settings.CAFile, Insecure: settings.Insecure,
		SyncReservations: settings.SyncsReservations(), SyncActive: settings.SyncsActiveClients(),
		FindDevices: settings.FindDevices, AuthMode: "api-key",
	}
	if settings.Timeout.Duration > 0 {
		wizard.Timeout = settings.Timeout.String()
	}
	if settings.Interval.Duration <= 0 {
		wizard.Interval = "2m"
	}
	if settings.Site == "" && integration.kind.Key == pages.UniFiRouter.Key {
		wizard.Site = "default"
	}
	if len(settings.Networks) == 0 {
		wizard.SyncReservations, wizard.SyncActive = true, true
	}
	if integration.adapter != nil {
		wizard.CredentialsConfigured, wizard.AuthMode, wizard.Username = integration.adapter.credentials(request.Context())
	}
	return wizard
}

// runRouterWizard advances the setup wizard. Each step is a server round trip
// because the network and zone steps need live data from the router, and the
// review step needs the same plan the reconciler would apply.
func (server *Server) runRouterWizard(writer http.ResponseWriter, request *http.Request) {
	integration, ok := server.requireRouter(writer, request)
	if !ok {
		return
	}
	if err := request.ParseForm(); err != nil {
		server.renderIntegrationsMutation(writer, request, http.StatusBadRequest, "", "Invalid setup form.")
		return
	}
	wizard := server.routerWizardFromRequest(request, integration)
	// A completed step marker or the Back button asks to revisit an earlier
	// step rather than advance, so that wins over the step being submitted.
	if target := strings.TrimSpace(request.FormValue("wizard_target")); target != "" {
		step, ok := pages.RouterWizardSteps.Back(request.FormValue("wizard_step"), target, wizard.SkipsStep)
		if !ok {
			server.renderWizard(writer, request, http.StatusBadRequest, wizard)
			return
		}
		server.routerWizardBack(writer, request, integration, wizard, step)
		return
	}
	switch request.FormValue("wizard_step") {
	case pages.RouterStepConnect:
		server.routerWizardConnect(writer, request, integration, wizard)
	case pages.RouterStepNetworks:
		server.routerWizardZones(writer, request, integration, wizard)
	case pages.RouterStepZones:
		server.routerWizardReview(writer, request, integration, wizard)
	case pages.RouterStepReview:
		server.routerWizardFinish(writer, request, integration, wizard)
	default:
		server.renderWizard(writer, request, http.StatusBadRequest, wizard)
	}
}

// routerWizardFromRequest rebuilds the operator's choices from the posted
// form and fills in anything the current step has not collected yet.
func (server *Server) routerWizardFromRequest(request *http.Request, integration routerConsole) pages.RouterWizardView {
	wizard := routerWizardFromForm(request, integration.kind)
	// The connection step no longer asks what to publish, so those choices are
	// absent until the networks step submits them. Seed them from the saved
	// configuration instead of reading unchecked boxes as deliberate answers.
	if !request.Form.Has("sources_present") {
		settings := integration.section(server.config.Current().Config)
		wizard.SyncReservations = settings.SyncsReservations()
		wizard.SyncActive = settings.SyncsActiveClients()
		wizard.FindDevices = settings.FindDevices
		if len(settings.Networks) == 0 {
			wizard.SyncReservations, wizard.SyncActive = true, true
		}
		if settings.Interval.Duration > 0 {
			wizard.Interval = settings.Interval.String()
		}
	}
	return wizard
}

// routerWizardBack re-renders an earlier step with everything the operator
// has entered so far. Discovery steps re-read the router so the lists are
// never stale.
func (server *Server) routerWizardBack(writer http.ResponseWriter, request *http.Request, integration routerConsole, wizard pages.RouterWizardView, target string) {
	switch target {
	case pages.RouterStepNetworks, pages.RouterStepZones:
		inventory, err := integration.adapter.inventory(request.Context(), wizard)
		if err != nil {
			wizard.Step, wizard.Error = pages.RouterStepConnect, integration.adapter.connectionMessage(err)
			server.renderWizard(writer, request, http.StatusBadGateway, wizard)
			return
		}
		wizard.Networks = routerWizardNetworks(inventory, integration.section(server.config.Current().Config).RouterSync, wizard)
		if target == pages.RouterStepNetworks {
			wizard.Step = pages.RouterStepNetworks
			break
		}
		wizard.Step = pages.RouterStepZones
		wizard.ZoneOptions = server.writableZoneNames()
		// Zone choices already entered survive the trip back; a first visit
		// falls back to whatever the networks step selected.
		if routerFormNetworkCount(request) > 0 {
			wizard.Networks = make([]pages.RouterWizardNetworkView, routerFormNetworkCount(request))
			routerZoneChoicesFromForm(request, &wizard)
		} else {
			wizard.Networks = routerSelectedNetworks(wizard)
		}
		applyRouterPreviews(&wizard)
	default:
		wizard.Step = pages.RouterStepConnect
		wizard.CredentialsConfigured, _, _ = integration.adapter.credentials(request.Context())
	}
	server.renderWizard(writer, request, http.StatusOK, wizard)
}

// routerWizardFromForm rebuilds the operator's choices from the posted form.
// Secrets are never carried between steps: the connection step seals them in
// the vault and every later step reads them back from there.
func routerWizardFromForm(request *http.Request, kind pages.RouterKind) pages.RouterWizardView {
	wizard := pages.RouterWizardView{
		Kind:             kind,
		Open:             true,
		URL:              strings.TrimRight(strings.TrimSpace(request.FormValue("controller_url")), "/"),
		Site:             strings.TrimSpace(request.FormValue("site")),
		AuthMode:         strings.TrimSpace(request.FormValue("auth_mode")),
		Username:         strings.TrimSpace(request.FormValue("username")),
		CAFile:           strings.TrimSpace(request.FormValue("tls_ca_file")),
		Insecure:         request.FormValue("tls_insecure") == "true",
		Timeout:          strings.TrimSpace(request.FormValue("timeout")),
		Interval:         strings.TrimSpace(request.FormValue("interval")),
		SyncReservations: request.FormValue("source_reservations") == "true",
		SyncActive:       request.FormValue("source_active") == "true",
		FindDevices:      request.FormValue("find_devices") == "true",
		Selected:         request.Form["network"],
	}
	if kind.Key == pages.UniFiRouter.Key && wizard.Site == "" {
		wizard.Site = "default"
	}
	if kind.Key != pages.UniFiRouter.Key {
		wizard.Site, wizard.Username = "", ""
	}
	if wizard.AuthMode != "account" || kind.Key != pages.UniFiRouter.Key {
		wizard.AuthMode = "api-key"
	}
	if wizard.Interval == "" {
		wizard.Interval = "2m"
	}
	return wizard
}

func (server *Server) routerWizardConnect(writer http.ResponseWriter, request *http.Request, integration routerConsole, wizard pages.RouterWizardView) {
	wizard.Step = pages.RouterStepConnect
	if _, err := routerWizardTimeout(wizard); err != nil {
		wizard.Error = err.Error()
		server.renderWizard(writer, request, http.StatusUnprocessableEntity, wizard)
		return
	}
	// The router reads the stored credentials, so the new ones are stored to
	// try them, and the ones that worked before come back if the router
	// refuses them or can't be reached. A typo must not stop the running sync.
	restore := integration.adapter.keepCredentials(request.Context())
	if err := integration.adapter.saveCredentials(request, wizard); err != nil {
		wizard.Error = err.Error()
		server.renderWizard(writer, request, http.StatusUnprocessableEntity, wizard)
		return
	}
	inventory, err := integration.adapter.inventory(request.Context(), wizard)
	if err != nil {
		if restoreErr := restore(request.Context()); restoreErr != nil {
			server.logger.Warn("restore "+integration.kind.Name+" credentials", "error", restoreErr)
		}
		wizard.CredentialsConfigured, _, _ = integration.adapter.credentials(request.Context())
		wizard.Error = integration.adapter.connectionMessage(err)
		server.renderWizard(writer, request, http.StatusBadGateway, wizard)
		return
	}
	wizard.CredentialsConfigured = true
	server.recordControlPlaneAudit(request, "integrations."+integration.kind.Key+".credentials",
		"stored "+integration.kind.Name+" "+integration.kind.Device+" credentials")
	wizard.Step = pages.RouterStepNetworks
	wizard.Networks = routerWizardNetworks(inventory, integration.section(server.config.Current().Config).RouterSync, wizard)
	if len(wizard.Networks) == 0 {
		wizard.Error = "The " + integration.kind.Device + " reported no " + integration.kind.Network + "s."
		if integration.kind.Key == pages.UniFiRouter.Key {
			wizard.Error = "The controller reported no networks for this site. Check the site name and try again."
		}
		wizard.Step = pages.RouterStepConnect
		server.renderWizard(writer, request, http.StatusUnprocessableEntity, wizard)
		return
	}
	server.renderWizard(writer, request, http.StatusOK, wizard)
}

// routerWizardTimeout reads the request timeout field. Blank is zero, which
// leaves the default in place; anything else must be a duration the
// configuration accepts.
func routerWizardTimeout(wizard pages.RouterWizardView) (time.Duration, error) {
	if wizard.Timeout == "" {
		return 0, nil
	}
	timeout, err := durationfmt.Parse(wizard.Timeout)
	if err != nil || timeout < config.MinimumUniFiTimeout || timeout > config.MaximumUniFiTimeout {
		return 0, errors.New("Enter a request timeout from 5s to 10m, or leave it blank for " + wizard.Kind.DefaultTimeout + ".")
	}
	return timeout, nil
}

// routerWizardNetworks merges what the router reports with any mapping the
// operator already saved, so re-running the wizard shows current choices.
func routerWizardNetworks(inventory routers.Inventory, settings config.RouterSync, wizard pages.RouterWizardView) []pages.RouterWizardNetworkView {
	counts := inventory.HostCounts()
	existing := make(map[string]config.RouterNetwork, len(settings.Networks))
	for _, network := range settings.Networks {
		existing[network.ID] = network
	}
	reselecting := len(wizard.Selected) > 0
	networks := make([]pages.RouterWizardNetworkView, 0, len(inventory.Networks))
	for _, network := range inventory.Networks {
		view := pages.RouterWizardNetworkView{
			ID: network.ID, Name: network.Name, Hosts: counts[network.ID],
			Subnet: routerSubnetLabel(network.Subnets), Template: routers.DefaultHostnameTemplate,
			TTL: 300, Reverse: true,
		}
		if mapping, found := existing[network.ID]; found {
			view.Selected = mapping.Enabled
			view.Zone, view.Template, view.TTL, view.Reverse = mapping.Zone, mapping.HostnameTemplate, mapping.TTL, mapping.Reverse
		}
		if reselecting {
			view.Selected = slices.Contains(wizard.Selected, network.ID)
		}
		view.ReverseZones = routerReverseZoneNames(network.Subnets)
		networks = append(networks, view)
	}
	sort.SliceStable(networks, func(left, right int) bool {
		return strings.ToLower(networks[left].Name) < strings.ToLower(networks[right].Name)
	})
	return networks
}

func routerSubnetLabel(subnets []netip.Prefix) string {
	labels := make([]string, 0, len(subnets))
	for _, subnet := range subnets {
		labels = append(labels, subnet.String())
	}
	return strings.Join(labels, ", ")
}

func routerReverseZoneNames(subnets []netip.Prefix) []string {
	names := make([]string, 0, len(subnets))
	for _, subnet := range subnets {
		name, err := dnsname.ReverseZone(subnet)
		if err != nil {
			continue
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

func (server *Server) routerWizardZones(writer http.ResponseWriter, request *http.Request, integration routerConsole, wizard pages.RouterWizardView) {
	inventory, err := integration.adapter.inventory(request.Context(), wizard)
	if err != nil {
		wizard.Step, wizard.Error = pages.RouterStepConnect, integration.adapter.connectionMessage(err)
		server.renderWizard(writer, request, http.StatusBadGateway, wizard)
		return
	}
	wizard.Networks = routerWizardNetworks(inventory, integration.section(server.config.Current().Config).RouterSync, wizard)
	if len(wizard.Selected) == 0 && !(wizard.FindDevices && wizard.Kind.FindsDevices) {
		wizard.Step = pages.RouterStepNetworks
		wizard.Error = "Select at least one " + wizard.Kind.Network + " to synchronize."
		if wizard.Kind.FindsDevices {
			wizard.Error = "Select at least one " + wizard.Kind.Network + " to synchronize, or use " + wizard.Kind.Name + " only to find devices."
		}
		server.renderWizard(writer, request, http.StatusUnprocessableEntity, wizard)
		return
	}
	if pages.RouterWizardSteps.Next(pages.RouterStepNetworks, wizard.SkipsStep) == pages.RouterStepReview {
		// Finding devices alone maps no zones, so it goes straight to review.
		wizard.Networks = nil
		server.renderRouterReview(writer, request, integration, wizard)
		return
	}
	wizard.Step = pages.RouterStepZones
	wizard.Networks = routerSelectedNetworks(wizard)
	wizard.ZoneOptions = server.writableZoneNames()
	applyRouterPreviews(&wizard)
	server.renderWizard(writer, request, http.StatusOK, wizard)
}

func routerSelectedNetworks(wizard pages.RouterWizardView) []pages.RouterWizardNetworkView {
	selected := make([]pages.RouterWizardNetworkView, 0, len(wizard.Selected))
	for _, network := range wizard.Networks {
		if slices.Contains(wizard.Selected, network.ID) {
			network.Selected = true
			selected = append(selected, network)
		}
	}
	return selected
}

// writableZoneNames lists the zones a router sync can publish into: Primary
// and Forwarder zones, which hold locally authored records.
func (server *Server) writableZoneNames() []string {
	zones := server.zones.Current().Zones
	names := make([]string, 0, len(zones))
	for _, current := range zones {
		if zone.AcceptsDynamicUpdates(current.Type) {
			names = append(names, current.Name)
		}
	}
	sort.Strings(names)
	return names
}

// applyRouterPreviews fills each row's sample name so the mapping step shows
// exactly what the templates produce.
func applyRouterPreviews(wizard *pages.RouterWizardView) {
	for index := range wizard.Networks {
		network := &wizard.Networks[index]
		if network.Zone == "" {
			continue
		}
		network.Preview = routerPreviewName(network.Template, network.Name, network.Zone)
	}
}

// routerZoneChoicesFromForm reads the per-network zone mapping fields. Field
// names are suffixed with the network index rather than its identifier
// because router identifiers are opaque and would make brittle form keys.
func routerZoneChoicesFromForm(request *http.Request, wizard *pages.RouterWizardView) {
	for index := range wizard.Networks {
		network := &wizard.Networks[index]
		suffix := strconv.Itoa(index)
		network.ID = strings.TrimSpace(request.FormValue("network_id_" + suffix))
		network.Name = strings.TrimSpace(request.FormValue("network_name_" + suffix))
		network.Subnet = strings.TrimSpace(request.FormValue("network_subnet_" + suffix))
		network.Zone = strings.TrimSpace(request.FormValue("zone_" + suffix))
		network.Template = strings.TrimSpace(request.FormValue("template_" + suffix))
		network.Reverse = request.FormValue("reverse_"+suffix) == "true"
		network.Selected = true
		if ttl, err := strconv.ParseUint(request.FormValue("ttl_"+suffix), 10, 32); err == nil && ttl > 0 {
			network.TTL = uint32(ttl)
		} else {
			network.TTL = 300
		}
		network.ReverseZones = routerReverseZoneNamesFromLabel(network.Subnet)
	}
}

func routerReverseZoneNamesFromLabel(label string) []string {
	subnets := make([]netip.Prefix, 0, 2)
	for _, field := range strings.Split(label, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(field))
		if err != nil {
			continue
		}
		subnets = append(subnets, prefix)
	}
	return routerReverseZoneNames(subnets)
}

func (server *Server) routerWizardReview(writer http.ResponseWriter, request *http.Request, integration routerConsole, wizard pages.RouterWizardView) {
	wizard.Networks = make([]pages.RouterWizardNetworkView, routerFormNetworkCount(request))
	routerZoneChoicesFromForm(request, &wizard)
	server.renderRouterReview(writer, request, integration, wizard)
}

// renderRouterReview previews the mapping the wizard collected.
func (server *Server) renderRouterReview(writer http.ResponseWriter, request *http.Request, integration routerConsole, wizard pages.RouterWizardView) {
	wizard.ZoneOptions = server.writableZoneNames()
	applyRouterPreviews(&wizard)
	settings := routerSyncFromWizard(wizard, wizard.Networks)
	if err := integration.adapter.validate(wizard, settings); err != nil {
		wizard.Step, wizard.Error = pages.RouterStepZones, err.Error()
		server.renderWizard(writer, request, http.StatusUnprocessableEntity, wizard)
		return
	}
	plan, err := integration.adapter.preview(request.Context(), wizard, settings)
	if err != nil {
		wizard.Step, wizard.Error = pages.RouterStepZones, integration.adapter.connectionMessage(err)
		server.renderWizard(writer, request, http.StatusBadGateway, wizard)
		return
	}
	wizard.Step = pages.RouterStepReview
	wizard.Plan = routerPlanView(plan)
	server.renderWizard(writer, request, http.StatusOK, wizard)
}

func routerFormNetworkCount(request *http.Request) int {
	count := 0
	for key := range request.Form {
		if strings.HasPrefix(key, "network_id_") {
			count++
		}
	}
	return count
}

func routerPlanView(plan routers.Plan) pages.RouterPlanView {
	view := pages.RouterPlanView{
		CreatedZones: plan.CreatedZones, Skipped: plan.Skipped, Hosts: plan.Hosts,
		Added:      routerPlanRecordViews(plan.Added),
		Updated:    routerPlanRecordViews(plan.Updated),
		Removed:    routerPlanRecordViews(plan.Removed),
		Publishing: routerPlanRecordViews(plan.Publishing),
	}
	view.Empty = plan.Empty()
	return view
}

func routerPlanRecordViews(records []routers.PlanRecord) []pages.RouterPlanRecordView {
	views := make([]pages.RouterPlanRecordView, 0, len(records))
	for _, record := range records {
		name := record.Name
		if name == "@" {
			name = record.Zone
		} else {
			name = record.Name + "." + record.Zone
		}
		views = append(views, pages.RouterPlanRecordView{Name: name, Type: record.Type, Value: record.Value})
	}
	return views
}

func (server *Server) routerWizardFinish(writer http.ResponseWriter, request *http.Request, integration routerConsole, wizard pages.RouterWizardView) {
	wizard.Networks = make([]pages.RouterWizardNetworkView, routerFormNetworkCount(request))
	routerZoneChoicesFromForm(request, &wizard)
	settings := routerSyncFromWizard(wizard, wizard.Networks)
	settings.Enabled = true
	editor, ok := server.config.(settingsEditor)
	if !ok {
		server.renderIntegrationsMutation(writer, request, http.StatusNotImplemented, "", "Settings are read-only.")
		return
	}
	if err := editor.Update(request.Context(), func(candidate *config.Config) error {
		integration.adapter.store(candidate, wizard, settings)
		return nil
	}); err != nil {
		wizard.Step, wizard.Error = pages.RouterStepZones, err.Error()
		wizard.ZoneOptions = server.writableZoneNames()
		server.renderWizard(writer, request, http.StatusUnprocessableEntity, wizard)
		return
	}
	integration.adapter.SyncNow()
	name := integration.kind.Name
	summary := fmt.Sprintf("enabled %s synchronization for %d %ss", name, len(settings.ActiveNetworks()), integration.kind.Network)
	if !settings.Publishes() {
		summary = "enabled " + name + " to find devices without publishing records"
	}
	server.recordControlPlaneAudit(request, "integrations."+integration.kind.Key+".configure", summary)
	writer.Header().Set("HX-Replace-Url", "/integrations")
	server.renderIntegrationsMutation(writer, request, http.StatusOK, name+" synchronization is set up. The first sync is running now.", "")
}

func (server *Server) renderWizard(writer http.ResponseWriter, request *http.Request, status int, wizard pages.RouterWizardView) {
	view := server.integrationsView(request, "", "")
	routerView(&view, wizard.Kind).Wizard = wizard
	writeFragmentStatus(writer, status)
	server.render(writer, request, pages.IntegrationsContent(view))
}

// unifiAdapter reaches the UniFi synchronizer.
type unifiAdapter struct{ unifiController }

func (unifiAdapter) section(configuration config.Config) routerSection {
	settings := configuration.UniFi
	return routerSection{RouterSync: settings.RouterSync, URL: settings.ControllerURL, Site: settings.Site}
}

func (adapter unifiAdapter) keepCredentials(ctx context.Context) func(context.Context) error {
	stored, configured := adapter.StoredCredentials(ctx)
	return func(ctx context.Context) error {
		if !configured {
			return adapter.ForgetCredentials(ctx)
		}
		return adapter.PutCredentials(ctx, stored)
	}
}

func (adapter unifiAdapter) credentials(ctx context.Context) (bool, string, string) {
	credentials, configured := adapter.StoredCredentials(ctx)
	return configured, unifiAuthMode(credentials), credentials.Username
}

func unifiAuthMode(credentials unifi.Credentials) string {
	if strings.TrimSpace(credentials.APIKey) == "" && strings.TrimSpace(credentials.Username) != "" {
		return "account"
	}
	return "api-key"
}

func (adapter unifiAdapter) saveCredentials(request *http.Request, wizard pages.RouterWizardView) error {
	stored, _ := adapter.StoredCredentials(request.Context())
	var credentials unifi.Credentials
	if wizard.AuthMode == "account" {
		password := request.FormValue("password")
		if strings.TrimSpace(password) == "" {
			password = stored.Password
		}
		if wizard.Username == "" || strings.TrimSpace(password) == "" {
			return errors.New("Enter the local account username and password.")
		}
		credentials = unifi.Credentials{Username: wizard.Username, Password: password}
	} else {
		apiKey := strings.TrimSpace(request.FormValue("api_key"))
		if apiKey == "" {
			apiKey = strings.TrimSpace(stored.APIKey)
		}
		if apiKey == "" {
			return errors.New("Enter the UniFi API key.")
		}
		credentials = unifi.Credentials{APIKey: apiKey}
	}
	return adapter.PutCredentials(request.Context(), credentials)
}

func unifiSettings(wizard pages.RouterWizardView, shared config.RouterSync) config.UniFi {
	return config.UniFi{RouterSync: shared, ControllerURL: wizard.URL, Site: wizard.Site}
}

func (adapter unifiAdapter) inventory(ctx context.Context, wizard pages.RouterWizardView) (routers.Inventory, error) {
	return adapter.Inventory(ctx, unifiSettings(wizard, routerSyncFromWizard(wizard, nil)))
}

func (adapter unifiAdapter) preview(ctx context.Context, wizard pages.RouterWizardView, shared config.RouterSync) (routers.Plan, error) {
	return adapter.Preview(ctx, unifiSettings(wizard, shared))
}

func (unifiAdapter) validate(wizard pages.RouterWizardView, shared config.RouterSync) error {
	return unifiSettings(wizard, shared).Validate()
}

func (unifiAdapter) store(candidate *config.Config, wizard pages.RouterWizardView, shared config.RouterSync) {
	candidate.UniFi = unifiSettings(wizard, shared)
}

func (unifiAdapter) reset(candidate *config.Config) {
	candidate.UniFi = config.UniFi{Site: "default", RouterSync: config.RouterSync{Interval: config.Duration{Duration: 2 * time.Minute}}}
}

func (unifiAdapter) connectionMessage(err error) string {
	if errors.Is(err, unifi.ErrUnauthorized) {
		return "The controller rejected these credentials. Check the API key, or switch to a local account."
	}
	if strings.Contains(err.Error(), "certificate") {
		return err.Error() + ". UniFi consoles use a self-signed certificate: pin its issuer with a CA file, or accept the risk below."
	}
	return err.Error()
}

// opnsenseAdapter reaches the OPNsense synchronizer.
type opnsenseAdapter struct{ opnsenseController }

func (opnsenseAdapter) section(configuration config.Config) routerSection {
	settings := configuration.OPNsense
	return routerSection{RouterSync: settings.RouterSync, URL: settings.URL}
}

func (adapter opnsenseAdapter) keepCredentials(ctx context.Context) func(context.Context) error {
	stored, configured := adapter.StoredCredentials(ctx)
	return func(ctx context.Context) error {
		if !configured {
			return adapter.ForgetCredentials(ctx)
		}
		return adapter.PutCredentials(ctx, stored)
	}
}

func (adapter opnsenseAdapter) credentials(ctx context.Context) (bool, string, string) {
	_, configured := adapter.StoredCredentials(ctx)
	return configured, "api-key", ""
}

func (adapter opnsenseAdapter) saveCredentials(request *http.Request, _ pages.RouterWizardView) error {
	stored, _ := adapter.StoredCredentials(request.Context())
	credentials := opnsense.Credentials{
		Key:    strings.TrimSpace(request.FormValue("api_key")),
		Secret: strings.TrimSpace(request.FormValue("api_secret")),
	}
	// Both halves are kept or replaced together: a new key with the old
	// secret is never a pair that works.
	if credentials.Key == "" && credentials.Secret == "" {
		credentials = stored
	}
	if !credentials.Configured() {
		return errors.New("Enter the OPNsense API key and its secret.")
	}
	return adapter.PutCredentials(request.Context(), credentials)
}

func opnsenseSettings(wizard pages.RouterWizardView, shared config.RouterSync) config.OPNsense {
	return config.OPNsense{RouterSync: shared, URL: wizard.URL}
}

func (adapter opnsenseAdapter) inventory(ctx context.Context, wizard pages.RouterWizardView) (routers.Inventory, error) {
	return adapter.Inventory(ctx, opnsenseSettings(wizard, routerSyncFromWizard(wizard, nil)))
}

func (adapter opnsenseAdapter) preview(ctx context.Context, wizard pages.RouterWizardView, shared config.RouterSync) (routers.Plan, error) {
	return adapter.Preview(ctx, opnsenseSettings(wizard, shared))
}

func (opnsenseAdapter) validate(wizard pages.RouterWizardView, shared config.RouterSync) error {
	return opnsenseSettings(wizard, shared).Validate()
}

func (opnsenseAdapter) store(candidate *config.Config, wizard pages.RouterWizardView, shared config.RouterSync) {
	candidate.OPNsense = opnsenseSettings(wizard, shared)
}

// reset empties the section, which leaves it out of the file again.
func (opnsenseAdapter) reset(candidate *config.Config) {
	candidate.OPNsense = config.OPNsense{}
}

func (opnsenseAdapter) connectionMessage(err error) string {
	switch {
	case errors.Is(err, opnsense.ErrUnauthorized):
		return "The firewall rejected this API key. Check the key and its secret, and that the user it belongs to is enabled."
	case errors.Is(err, opnsense.ErrNoLeaseSource):
		return err.Error()
	case strings.Contains(err.Error(), "certificate"):
		return err.Error() + ". OPNsense uses a self-signed certificate: pin its issuer with a CA file, or accept the risk below."
	}
	return err.Error()
}

// sentenceCase capitalizes an error's first letter for display, since Go
// errors start lowercase and the card shows one as a sentence.
func sentenceCase(text string) string {
	if text == "" || text[0] < 'a' || text[0] > 'z' {
		return text
	}
	return strings.ToUpper(text[:1]) + text[1:]
}
