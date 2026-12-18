package web

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/web/pages"
)

// saveDHCPScope adds a scope, or saves the settings the scope dialog edits.
// Settings the dialog doesn't show, like options and reservations, stay as
// they are.
func (server *Server) saveDHCPScope(writer http.ResponseWriter, request *http.Request) {
	id, add := strings.TrimSpace(request.FormValue("id")), request.FormValue("new") != ""
	notice := "#" + pages.DHCPScopeNoticeID(id, request.FormValue("suggest"), add)
	server.dhcpMutation(writer, request, notice, func(service dhcpService, who actor) (string, error) {
		if add && id == "" {
			var err error
			if id, err = dhcpNewScopeID(service, who, request.FormValue("name")); err != nil {
				return "", err
			}
		}
		scope, err := dhcpScopeFromForm(service, who, id, add, request)
		if err != nil {
			return "", err
		}
		saved, err := service.SetScope(request.Context(), who, id, scope)
		if err != nil {
			return "", err
		}
		return "Saved scope " + dhcpScopeLabel(saved), nil
	})
}

func (server *Server) deleteDHCPScope(writer http.ResponseWriter, request *http.Request) {
	server.dhcpMutation(writer, request, "#dhcp-notice", func(service dhcpService, who actor) (string, error) {
		id := strings.TrimSpace(request.FormValue("id"))
		if err := service.RemoveScope(request.Context(), who, id); err != nil {
			return "", err
		}
		return "Removed scope " + id, nil
	})
}

// setDHCPEnabled turns the server on or off. When Turn On's probe finds
// another server, the page says which and offers Turn On Anyway.
func (server *Server) setDHCPEnabled(writer http.ResponseWriter, request *http.Request) {
	enabled, force := request.FormValue("enabled") == "true", request.FormValue("force") == "true"
	err := server.dhcpService().SetEnabled(request.Context(), requestActor(request, ""), enabled, force)
	var probed *dhcpProbeRefusal
	switch {
	case errors.As(err, &probed):
		view := server.dhcpPageView(request)
		view.Error, view.ProbeRefused = probed.Error(), true
		server.render(writer, request, pages.DHCPContent(view))
	case err != nil:
		server.renderDHCPProblem(writer, request, "#dhcp-notice", err)
	default:
		server.renderDHCP(writer, request, ifThenString(enabled, "Turned DHCP on", "Turned DHCP off"))
	}
}

// dhcpNewScopeID is the ID an add gets when its form leaves the ID empty:
// one made from the name, or lan, with -2, -3, and so on after it while
// another scope has it.
func dhcpNewScopeID(service dhcpService, who actor, name string) (string, error) {
	state, err := service.State(who)
	if err != nil {
		return "", err
	}
	base := config.DHCPScopeID(name)
	if base == "" {
		base = "lan"
	}
	taken := make(map[string]bool, len(state.Settings.Scopes))
	for _, scope := range state.Settings.Scopes {
		taken[strings.ToLower(scope.ID)] = true
	}
	id := base
	for suffix := 2; taken[id]; suffix++ {
		id = fmt.Sprintf("%s-%d", base, suffix)
	}
	return id, nil
}

// dhcpScopeFromForm starts from the saved scope, so a field the dialog
// doesn't show keeps its value, and an add can't replace a scope by reusing
// its ID.
func dhcpScopeFromForm(service dhcpService, who actor, id string, add bool, request *http.Request) (config.DHCPScope, error) {
	scope, err := service.Scope(who, id)
	switch {
	case add && err == nil:
		return config.DHCPScope{}, refuse(http.StatusUnprocessableEntity, "A scope with ID %s already exists", id)
	case add:
		scope = config.DHCPScope{}
	case err != nil:
		return config.DHCPScope{}, err
	}
	field := func(name string) string { return strings.TrimSpace(request.FormValue(name)) }
	scope.Name, scope.Subnet, scope.Router, scope.Domain = field("name"), field("subnet"), field("router"), field("domain")
	scope.DNS = dhcpFormList(request.FormValue("dns"))
	scope.Lease = config.Duration{}
	if lease := field("lease"); lease != "" {
		if err := scope.Lease.UnmarshalText([]byte(lease)); err != nil {
			return config.DHCPScope{}, refuse(http.StatusUnprocessableEntity, "Lease time must be a duration like 24h")
		}
	}
	start, end := field("range_start"), field("range_end")
	nodes := service.clusterNodes()
	if len(nodes) > 0 && (start != "" || end != "") && scope.ValidateRange("dhcp.scopes[0]", start, end) != nil {
		// The range as typed will be refused. Leave it whole, so the save's
		// validation names it once, with anything else that is wrong, rather
		// than once for each node's share.
		scope.Ranges, nodes = nil, nil
	}
	scope.Ranges, err = dhcpFormRanges(scope.Ranges, start, end, nodes)
	scope.Boot = dhcpFormBoot(scope.Boot, request)
	return scope, err
}

// dhcpFormBoot updates the scope's PXE boot fields from the dialog when any
// boot field was posted, keeping an existing boot table untouched for callers
// that don't send those inputs and dropping the table when every field is empty.
func dhcpFormBoot(current *config.DHCPBoot, request *http.Request) *config.DHCPBoot {
	keys := []string{"boot_next_server", "boot_server_name", "boot_file", "boot_uefi_file", "boot_uefi_arm64_file", "boot_ipxe_file"}
	posted := false
	for _, key := range keys {
		if _, ok := request.Form[key]; ok {
			posted = true
			break
		}
	}
	if !posted {
		return current
	}
	boot := config.DHCPBoot{}
	if current != nil {
		boot = *current
	}
	set := func(key string, target *string) {
		if _, ok := request.Form[key]; ok {
			*target = strings.TrimSpace(request.FormValue(key))
		}
	}
	set("boot_next_server", &boot.NextServer)
	set("boot_server_name", &boot.ServerName)
	set("boot_file", &boot.File)
	set("boot_uefi_file", &boot.UEFIFile)
	set("boot_uefi_arm64_file", &boot.UEFIARM64File)
	set("boot_ipxe_file", &boot.IPXEFile)
	if boot == (config.DHCPBoot{}) {
		return nil
	}
	return &boot
}

// dhcpFirstRange sets the scope's first range, the one the dialog edits, and
// keeps any others; an empty start and end remove it.
func dhcpFirstRange(ranges []config.DHCPRange, start, end string) []config.DHCPRange {
	if start == "" && end == "" {
		if len(ranges) > 0 {
			return ranges[1:]
		}
		return nil
	}
	if len(ranges) == 0 {
		return []config.DHCPRange{{Start: start, End: end}}
	}
	ranges = append([]config.DHCPRange(nil), ranges...)
	ranges[0].Start, ranges[0].End = start, end
	return ranges
}

func dhcpFormList(value string) []string {
	var list []string
	for _, item := range splitFormLines(value) {
		if item = strings.TrimSpace(item); item != "" {
			list = append(list, item)
		}
	}
	return list
}

func dhcpScopeLabel(scope config.DHCPScope) string {
	if scope.Name != "" {
		return scope.Name
	}
	return scope.ID
}
