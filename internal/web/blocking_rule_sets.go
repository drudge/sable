package web

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/insights/devices"
	"github.com/drudge/sable/internal/insights/services"
	"github.com/drudge/sable/internal/querylog"
	"github.com/drudge/sable/internal/web/pages"
)

// ruleSetsTab is the Blocking tab that lists rule sets.
const ruleSetsTab = "rule-sets"

// ruleSetForm fills the Add Rule Set dialog.
func (server *Server) ruleSetForm(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	server.render(writer, request, pages.RuleSetForm())
}

// addRuleSet adds a rule set by name, then opens its panel over the page so
// its devices, block lists, and domains can be set there.
func (server *Server) addRuleSet(writer http.ResponseWriter, request *http.Request) {
	name := strings.TrimSpace(request.FormValue("name"))
	message, err := server.ruleSetService().Add(request.Context(), requestActor(request, ""), name)
	if err != nil {
		server.renderRuleSetProblem(writer, request, err)
		return
	}
	writer.Header().Set("HX-Push-Url", pages.RuleSetPath(name))
	server.renderPolicyChange(writer, request, ruleSetsTab, message, nil)
}

// renameRuleSet renames a rule set from its panel's title, moving its
// devices with it, and gives the open panel the new name's address.
func (server *Server) renameRuleSet(writer http.ResponseWriter, request *http.Request) {
	original, name := request.FormValue("original"), strings.TrimSpace(request.FormValue("name"))
	message := "Rule set " + original + " renamed to " + name
	err := server.ruleSetService().Change(request.Context(), requestActor(request, ""), original, func(set *config.RuleSet) { set.Name = name }, message)
	if err != nil {
		server.renderRuleSetChange(writer, request, original, "", err)
		return
	}
	// The editor posts with edit=name so a problem leaves it open; once saved,
	// the panel shows the new name.
	request.URL.RawQuery = ""
	writer.Header().Set("HX-Replace-Url", pages.RuleSetPath(name))
	server.renderRuleSetChange(writer, request, name, message, nil)
}

// setRuleSetBlocking turns blocking on or off for a rule set's devices.
func (server *Server) setRuleSetBlocking(writer http.ResponseWriter, request *http.Request) {
	name, off := request.FormValue("name"), request.FormValue("blocking") != "on"
	message := "Blocking is on for " + name + " devices"
	if off {
		message = "Blocking is off for " + name + " devices"
	}
	err := server.ruleSetService().Change(request.Context(), requestActor(request, ""), name, func(set *config.RuleSet) { set.Off = off }, message)
	server.renderRuleSetChange(writer, request, name, message, err)
}

// setRuleSetLists replaces the block lists a rule set uses with the ones
// checked in its panel.
func (server *Server) setRuleSetLists(writer http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil {
		server.renderRuleSetChange(writer, request, "", "", refuse(http.StatusBadRequest, "Sable could not read the form."))
		return
	}
	name, lists := request.FormValue("name"), request.Form["lists"]
	message := ruleSetListsMessage(name, lists)
	err := server.ruleSetService().Change(request.Context(), requestActor(request, ""), name, func(set *config.RuleSet) { set.Lists = lists }, message)
	server.renderRuleSetChange(writer, request, name, message, err)
}

func (server *Server) deleteRuleSet(writer http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil {
		server.renderPolicyChange(writer, request, ruleSetsTab, "", refuse(http.StatusBadRequest, "Invalid rule set form."))
		return
	}
	message, err := server.ruleSetService().Delete(request.Context(), requestActor(request, ""), request.FormValue("name"))
	server.renderPolicyChange(writer, request, ruleSetsTab, message, err)
}

// saveDefaultLists sets the block lists for devices without a rule set from
// the Default panel. Choosing Only These Lists with none checked yet starts
// from every list, to uncheck from there.
func (server *Server) saveDefaultLists(writer http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil {
		server.renderRuleSetChange(writer, request, config.DefaultRuleSetName, "", refuse(http.StatusBadRequest, "Sable could not read the form."))
		return
	}
	var lists []string
	// "Every list" sends no lists, which is what an empty choice means too.
	if request.FormValue("scope") == "chosen" {
		if lists = request.Form["lists"]; len(lists) == 0 && len(server.config.Current().Config.Blocking.DefaultLists) == 0 {
			for _, list := range server.config.Current().Config.Blocking.Lists {
				lists = append(lists, list.Name)
			}
		}
		if len(lists) == 0 {
			server.renderRuleSetChange(writer, request, config.DefaultRuleSetName, "", refuse(http.StatusUnprocessableEntity, "Choose at least one block list, or All Your Block Lists."))
			return
		}
	}
	message, err := server.ruleSetService().SetDefaultLists(request.Context(), requestActor(request, ""), lists)
	server.renderRuleSetChange(writer, request, config.DefaultRuleSetName, message, err)
}

// renderRuleSetProblem shows why the rule set dialog could not save, inside
// it, leaving what was typed alone.
func (server *Server) renderRuleSetProblem(writer http.ResponseWriter, request *http.Request, err error) {
	server.renderFormProblem(writer, request, "#rule-set-notice", err)
}

// renderFormProblem shows why a form could not save in its notice, the
// element target names, leaving what was typed alone.
func (server *Server) renderFormProblem(writer http.ResponseWriter, request *http.Request, target string, err error) {
	writer.Header().Set("HX-Retarget", target)
	writer.Header().Set("HX-Reswap", "innerHTML")
	writeFragmentStatus(writer, serviceStatus(err))
	server.render(writer, request, pages.ToastSticky(sentence(err.Error()), "error"))
}

// ruleSetViews describes each rule set with the devices in it, and its
// schedules as they stand now, in the viewer's time format.
func (server *Server) ruleSetViews(request *http.Request, configuration config.Config) []pages.RuleSetView {
	label := server.clientLabeler(request.Context())
	display, now := requestTimeDisplay(request), time.Now()
	views := make([]pages.RuleSetView, 0, len(configuration.Blocking.RuleSets))
	for _, set := range configuration.Blocking.RuleSets {
		view := ruleSetView(set)
		view.Schedules = ruleSetSchedules(set, display, now)
		for _, client := range configuration.Clients {
			if client.RuleSet == set.Name {
				view.Devices = append(view.Devices, pages.RuleSetDevice{
					Label: label(client), Entry: cmp.Or(client.MAC, client.Address), Kind: clientEntryKind(client), Type: client.Type,
				})
			}
		}
		views = append(views, view)
	}
	return views
}

// clientLabeler names devices by the name the operator or UniFi gave each
// one, or else its hardware address or address. It reads the given names
// only when a device needs them.
func (server *Server) clientLabeler(ctx context.Context) func(config.Client) string {
	var given *devices.GivenNames
	return func(client config.Client) string {
		if client.Name != "" {
			return client.Name
		}
		if given == nil {
			names := server.givenClientNames(ctx, time.Now().Add(-devices.Lookback))
			given = &names
		}
		if client.MAC != "" {
			return cmp.Or(given.Hardware(client.MAC), client.MAC)
		}
		return cmp.Or(given.Address(client.Address), client.Address)
	}
}

func clientEntryKind(client config.Client) string {
	switch {
	case client.MAC != "":
		return "mac"
	case strings.Contains(client.Address, "/"):
		return "network"
	default:
		return "address"
	}
}

func ruleSetView(set config.RuleSet) pages.RuleSetView {
	view := pages.RuleSetView{
		Name: set.Name, Off: set.Off, Lists: slices.Clone(set.Lists),
		Domains: slices.Clone(set.Domains), AllowedDomains: slices.Clone(set.AllowedDomains),
	}
	for _, id := range set.Apps {
		if service, found := services.Find(id); found {
			view.Apps = append(view.Apps, ruleSetApp(service))
		}
	}
	for _, id := range set.RestrictedApps {
		if service, found := services.Find(id); found {
			app := ruleSetApp(service)
			app.Restricted = app.Restriction != ""
			view.Apps = append(view.Apps, app)
		}
	}
	slices.SortFunc(view.Apps, func(left, right pages.RuleSetApp) int { return strings.Compare(left.Name, right.Name) })
	return view
}

func ruleSetApp(service services.Service) pages.RuleSetApp {
	app := pages.RuleSetApp{ID: service.ID, Name: service.Name, Category: service.Category}
	if restriction, found := services.RestrictionFor(service.ID); found {
		app.Restriction, app.RestrictOnly = restriction.Label, restriction.Only
	}
	return app
}

// ruleSetAppPicker swaps a rule set's panel for the app picker.
func (server *Server) ruleSetAppPicker(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	name := request.URL.Query().Get("name")
	set, found := server.ruleSet(name)
	if !found {
		server.renderRuleSetChange(writer, request, name, "", refuse(http.StatusNotFound, "There is no rule set called %s.", name))
		return
	}
	server.render(writer, request, pages.RuleSetAppPicker(ruleSetAppPickerView(set)))
}

// ruleSet finds a rule set by name in the current config.
func (server *Server) ruleSet(name string) (config.RuleSet, bool) {
	sets := server.config.Current().Config.Blocking.RuleSets
	index := slices.IndexFunc(sets, func(set config.RuleSet) bool { return set.Name == name })
	if index < 0 {
		return config.RuleSet{}, false
	}
	return sets[index], true
}

// ruleSetAppPickerView offers the apps a rule set can block, each one
// checked when it does.
func ruleSetAppPickerView(set config.RuleSet) pages.RuleSetAppPickerView {
	chosen := slices.Concat(set.Apps, set.RestrictedApps)
	return pages.RuleSetAppPickerView{Name: set.Name, Groups: ruleSetAppGroups(chosen, true)}
}

// ruleSetAppGroups offers the apps in the categories a rule set can block,
// by category, plus any other app already chosen, so saving never drops one
// set in the config file. With restrictable, it offers the search engines
// that have a restricted mode too, for a rule set to restrict.
func ruleSetAppGroups(chosen []string, restrictable bool) []pages.RuleSetAppGroup {
	categories := slices.Clone(services.BlockCategories)
	if restrictable {
		categories = append(categories, services.CategorySearch)
	}
	for _, id := range chosen {
		if service, found := services.Find(id); found && !slices.Contains(categories, service.Category) {
			categories = append(categories, service.Category)
		}
	}
	groups := make([]pages.RuleSetAppGroup, len(categories))
	for index, category := range categories {
		groups[index].Category = category
	}
	for _, service := range services.All() {
		index := slices.Index(categories, service.Category)
		picked := slices.Contains(chosen, service.ID)
		_, canRestrict := services.RestrictionFor(service.ID)
		offered := slices.Contains(services.BlockCategories, service.Category) || (restrictable && canRestrict)
		if index < 0 || (!picked && !offered) {
			continue
		}
		app := ruleSetApp(service)
		app.Chosen = picked
		groups[index].Apps = append(groups[index].Apps, app)
	}
	for index := range groups {
		slices.SortFunc(groups[index].Apps, func(left, right pages.RuleSetApp) int { return strings.Compare(left.Name, right.Name) })
	}
	return groups
}

// saveRuleSetApps replaces the apps a rule set blocks or restricts with the
// ones checked in the picker, then shows its panel again. An app it already
// restricts stays restricted; a newly picked search engine starts on
// SafeSearch, and any other app is blocked.
func (server *Server) saveRuleSetApps(writer http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil {
		server.renderRuleSetChange(writer, request, "", "", refuse(http.StatusBadRequest, "Sable could not read the form."))
		return
	}
	name, apps := request.FormValue("name"), request.Form["app"]
	set, _ := server.ruleSet(name)
	blocked, restricted := splitRuleSetApps(apps, set.RestrictedApps)
	message := ruleSetAppsMessage(name, blocked)
	switch {
	case len(restricted) > 0 && len(blocked) == 0:
		message = fmt.Sprintf("%s restricts %s", name, pluralApps(len(restricted)))
	case len(restricted) > 0:
		message += fmt.Sprintf(" and restricts %s", pluralApps(len(restricted)))
	}
	err := server.ruleSetService().SetApps(request.Context(), requestActor(request, ""), name, blocked, restricted, message)
	server.renderRuleSetChange(writer, request, name, message, err)
}

// splitRuleSetApps sorts picked apps into blocked and restricted ones.
func splitRuleSetApps(picked, restricted []string) (blocked, stillRestricted []string) {
	for _, id := range picked {
		restriction, canRestrict := services.RestrictionFor(id)
		service, _ := services.Find(id)
		switch {
		case canRestrict && (slices.Contains(restricted, id) || restriction.Only || service.Category == services.CategorySearch):
			stillRestricted = append(stillRestricted, id)
		default:
			blocked = append(blocked, id)
		}
	}
	return blocked, stillRestricted
}

// setRuleSetAppState moves an app a rule set has between blocked and
// restricted.
func (server *Server) setRuleSetAppState(writer http.ResponseWriter, request *http.Request) {
	name, app, state := request.FormValue("name"), request.FormValue("app"), request.FormValue("state")
	set, found := server.ruleSet(name)
	if !found {
		server.renderRuleSetChange(writer, request, name, "", refuse(http.StatusNotFound, "There is no rule set called %s.", name))
		return
	}
	service, _ := services.Find(app)
	restriction, canRestrict := services.RestrictionFor(app)
	label := cmp.Or(service.Name, app)
	without := func(ids []string) []string {
		return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return id == app })
	}
	blocked, restricted := without(set.Apps), without(set.RestrictedApps)
	if len(blocked) == len(set.Apps) && len(restricted) == len(set.RestrictedApps) {
		server.renderRuleSetChange(writer, request, name, "", refuse(http.StatusUnprocessableEntity, "%s doesn't block or restrict %s.", name, label))
		return
	}
	var message string
	switch {
	case state == "restricted" && canRestrict:
		restricted, message = append(restricted, app), fmt.Sprintf("%s uses %s for %s", name, restriction.Label, label)
	case state == "blocked" && !restriction.Only:
		blocked, message = append(blocked, app), name+" blocks "+label
	default:
		server.renderRuleSetChange(writer, request, name, "", refuse(http.StatusUnprocessableEntity, "%s can't be %s.", label, state))
		return
	}
	err := server.ruleSetService().SetApps(request.Context(), requestActor(request, ""), name, blocked, restricted, message)
	server.renderRuleSetChange(writer, request, name, message, err)
}

// deleteRuleSetApp stops a rule set blocking or restricting one app.
func (server *Server) deleteRuleSetApp(writer http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil {
		server.renderRuleSetChange(writer, request, "", "", refuse(http.StatusBadRequest, "Sable could not read the form."))
		return
	}
	name, app := request.FormValue("name"), request.FormValue("app")
	set, found := server.ruleSet(name)
	if !found {
		server.renderRuleSetChange(writer, request, name, "", refuse(http.StatusNotFound, "There is no rule set called %s.", name))
		return
	}
	service, _ := services.Find(app)
	label := cmp.Or(service.Name, app)
	without := func(ids []string) []string {
		return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return id == app })
	}
	blocked, restricted := without(set.Apps), without(set.RestrictedApps)
	message := name + " no longer blocks " + label
	switch {
	case len(restricted) < len(set.RestrictedApps):
		message = name + " no longer restricts " + label
	case len(blocked) == len(set.Apps):
		server.renderRuleSetChange(writer, request, name, "", refuse(http.StatusUnprocessableEntity, "%s doesn't block %s.", name, label))
		return
	}
	err := server.ruleSetService().SetApps(request.Context(), requestActor(request, ""), name, blocked, restricted, message)
	server.renderRuleSetChange(writer, request, name, message, err)
}

func ruleSetListsMessage(name string, lists []string) string {
	switch len(lists) {
	case 0:
		return name + " uses no block lists, only its own domains and the Blocked tab"
	case 1:
		return name + " uses " + lists[0]
	default:
		return fmt.Sprintf("%s uses %d block lists", name, len(lists))
	}
}

func pluralApps(count int) string {
	if count == 1 {
		return "1 app"
	}
	return fmt.Sprintf("%d apps", count)
}

func ruleSetAppsMessage(name string, apps []string) string {
	switch len(apps) {
	case 0:
		return name + " no longer blocks any apps"
	case 1:
		service, _ := services.Find(apps[0])
		return name + " blocks " + cmp.Or(service.Name, apps[0])
	default:
		return fmt.Sprintf("%s blocks %d apps", name, len(apps))
	}
}

// ruleSetPanel fills a rule set's panel.
func (server *Server) ruleSetPanel(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	server.render(writer, request, pages.RuleSetDrawer(server.ruleSetDrawerView(request, request.URL.Query().Get("name"))))
}

func (server *Server) ruleSetDrawerView(request *http.Request, name string) pages.RuleSetDrawerView {
	configuration := server.config.Current().Config
	view := pages.RuleSetDrawerView{CanWrite: server.consoleView(request).CanWriteBlocking, EditingName: request.URL.Query().Get("edit") == "name"}
	for _, list := range configuration.Blocking.Lists {
		view.Lists = append(view.Lists, list.Name)
	}
	if name == config.DefaultRuleSetName {
		view.Default, view.DefaultLists = true, configuration.Blocking.DefaultLists
		view.Set.Name = name
		return view
	}
	index := slices.IndexFunc(configuration.Blocking.RuleSets, func(set config.RuleSet) bool { return set.Name == name })
	if index < 0 {
		view.Missing = true
		return view
	}
	set := configuration.Blocking.RuleSets[index]
	configuration.Blocking.RuleSets = []config.RuleSet{set}
	view.Set = server.ruleSetViews(request, configuration)[0]
	if view.CanWrite {
		view.DeviceOptions = server.ruleSetDeviceOptions(request.Context(), configuration, set.Name)
	}
	return view
}

// ruleSetDeviceLimit bounds how many seen devices the Add Device field
// offers.
const ruleSetDeviceLimit = 500

// ruleSetDeviceOptions offers the devices Sable has seen, by hardware
// address when it knows one, and the ones the operator named, leaving out
// those already in the rule set called name. An empty name leaves none out.
func (server *Server) ruleSetDeviceOptions(ctx context.Context, configuration config.Config, name string) []pages.DeviceOption {
	taken := map[string]bool{}
	for _, client := range configuration.Clients {
		if name != "" && client.RuleSet == name {
			taken[cmp.Or(client.MAC, client.Address)] = true
		}
	}
	var identities []querylog.ClientIdentity
	if reader, ok := server.queries.(clientIdentityReader); ok && server.insightsEnabled() {
		var err error
		if identities, err = reader.ClientIdentities(ctx, time.Now().Add(-devices.Lookback)); err != nil {
			server.logger.Warn("read client identities", "error", err)
		}
	}
	given := devices.NewGivenNames(identities, configuration.Clients)
	options := map[string]pages.DeviceOption{}
	add := func(entry, label, kind string) {
		if entry == "" || taken[entry] {
			return
		}
		option, found := options[entry]
		if !found || label != "" {
			option.Value, option.Label = entry, cmp.Or(label, option.Label, entry)
		}
		option.Type = cmp.Or(kind, option.Type)
		options[entry] = option
	}
	for _, identity := range identities {
		if identity.MAC != "" {
			add(identity.MAC, cmp.Or(given.Hardware(identity.MAC), identity.Hostname), identity.Kind)
		} else {
			add(identity.Address, cmp.Or(given.Address(identity.Address), identity.Hostname), identity.Kind)
		}
	}
	// The operator's name and type win over what the network says.
	for _, client := range configuration.Clients {
		add(cmp.Or(client.MAC, client.Address), client.Name, client.Type)
	}
	list := slices.SortedFunc(maps.Values(options), func(left, right pages.DeviceOption) int {
		return cmp.Or(strings.Compare(strings.ToLower(left.Label), strings.ToLower(right.Label)), strings.Compare(left.Value, right.Value))
	})
	return list[:min(len(list), ruleSetDeviceLimit)]
}

func (server *Server) addRuleSetDevice(writer http.ResponseWriter, request *http.Request) {
	server.changeRuleSetDevice(writer, request, true)
}

func (server *Server) deleteRuleSetDevice(writer http.ResponseWriter, request *http.Request) {
	server.changeRuleSetDevice(writer, request, false)
}

// changeRuleSetDevice puts a device, address, or network in a rule set, or
// takes it out, then shows the rule set's panel again with the page beneath.
// A device can be named by what the Add Device field offers or by its name.
func (server *Server) changeRuleSetDevice(writer http.ResponseWriter, request *http.Request, add bool) {
	if err := request.ParseForm(); err != nil {
		server.renderRuleSetChange(writer, request, "", "", refuse(http.StatusBadRequest, "Sable could not read the form."))
		return
	}
	name := request.FormValue("name")
	message, err := server.assignRuleSetDevice(request, name, strings.TrimSpace(request.FormValue("device")), add)
	server.renderRuleSetChange(writer, request, name, message, err)
}

func (server *Server) assignRuleSetDevice(request *http.Request, name, entry string, add bool) (string, error) {
	configuration := server.config.Current().Config
	if !slices.ContainsFunc(configuration.Blocking.RuleSets, func(set config.RuleSet) bool { return set.Name == name }) {
		return "", refuse(http.StatusNotFound, "No rule set is called %s. It may have been deleted.", name)
	}
	if add {
		entry = server.ruleSetDeviceEntry(request.Context(), configuration, name, entry)
	}
	device, ok := readClientEntry(entry)
	if !ok {
		return "", refuse(http.StatusUnprocessableEntity, "Enter a device Sable has seen, an IP address, a network such as 10.0.20.0/24, or a hardware address.")
	}
	label := server.clientLabeler(request.Context())(device)
	current := slices.IndexFunc(configuration.Clients, func(client config.Client) bool { return client.Key() == device.Key() && client.RuleSet == name })
	switch {
	case add && current >= 0:
		return "", refuse(http.StatusUnprocessableEntity, "%s is already in %s.", label, name)
	case !add && current < 0:
		return "", refuse(http.StatusUnprocessableEntity, "%s isn't in %s.", label, name)
	case add:
		device.RuleSet = name
	}
	var addresses []string
	if device.MAC != "" {
		var err error
		if addresses, err = server.deviceAddresses(request.Context(), "mac:"+device.MAC); err != nil {
			return "", err
		}
	}
	return server.ruleSetService().Assign(request.Context(), requestActor(request, ""), device, addresses, label)
}

// ruleSetDeviceEntry turns what was typed into the Add Device field into an
// entry: a device's name becomes the entry the field offers for it.
func (server *Server) ruleSetDeviceEntry(ctx context.Context, configuration config.Config, name, typed string) string {
	if _, ok := readClientEntry(typed); ok {
		return typed
	}
	for _, option := range server.ruleSetDeviceOptions(ctx, configuration, name) {
		if strings.EqualFold(option.Label, typed) {
			return option.Value
		}
	}
	return typed
}

// readClientEntry reads a hardware address, IP address, or network into the
// entry that names it in [[clients]].
func readClientEntry(entry string) (config.Client, bool) {
	if _, err := net.ParseMAC(entry); err == nil {
		return clientForEntry(entry), true
	}
	if _, err := netip.ParsePrefix(entry); err == nil {
		return clientForEntry(entry), true
	}
	if _, err := netip.ParseAddr(entry); err == nil {
		return clientForEntry(entry), true
	}
	return config.Client{}, false
}

func (server *Server) addRuleSetDomain(writer http.ResponseWriter, request *http.Request) {
	server.changeRuleSetDomain(writer, request, server.policyService().Add)
}

func (server *Server) deleteRuleSetDomain(writer http.ResponseWriter, request *http.Request) {
	server.changeRuleSetDomain(writer, request, server.policyService().Remove)
}

// changeRuleSetDomain adds a domain to, or takes one off, a rule set's own
// blocked or allowed list, then shows its panel again with the page beneath.
func (server *Server) changeRuleSetDomain(
	writer http.ResponseWriter,
	request *http.Request,
	change func(context.Context, actor, string, string, bool) (domainRuleChange, error),
) {
	if err := request.ParseForm(); err != nil {
		server.renderRuleSetChange(writer, request, "", "", refuse(http.StatusBadRequest, "Sable could not read the form."))
		return
	}
	name := request.FormValue("name")
	result, err := change(request.Context(), requestActor(request, ""), name, request.FormValue("domain"), request.FormValue("kind") == "allowed")
	if err == nil && !result.Changed {
		err = refuse(http.StatusUnprocessableEntity, "%s", sentence(result.Message))
	}
	server.renderRuleSetChange(writer, request, name, result.Message, err)
}

func (server *Server) renderRuleSetChange(writer http.ResponseWriter, request *http.Request, name, message string, err error) {
	view := server.ruleSetDrawerView(request, name)
	if err != nil {
		view.Error = sentence(err.Error())
		writeFragmentStatus(writer, serviceStatus(err))
	} else {
		view.Message = sentence(message)
	}
	if !server.render(writer, request, pages.RuleSetDrawer(view)) {
		return
	}
	page := server.blockingView(request, "", "", ruleSetsTab)
	page.OutOfBand = true
	server.render(writer, request, pages.BlockingContent(page))
}
