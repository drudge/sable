package web

import (
	"errors"
	"net/http"
	"time"

	"github.com/drudge/sable/internal/store"
	"github.com/drudge/sable/internal/web/pages"
	"github.com/drudge/sable/internal/zone"
)

func (server *Server) integrationsPage(writer http.ResponseWriter, request *http.Request) {
	view := server.integrationsView(request, "", "")
	view.DynamicDNS.Setup = request.URL.Query().Get("setup") == "dynamic-dns"
	view.MCP.Setup = request.URL.Query().Get("setup") == "mcp"
	for _, integration := range server.routerConsoles() {
		if request.URL.Query().Get("setup") == integration.kind.Key {
			routerView(&view, integration.kind).Wizard = server.newRouterWizard(request, integration)
		}
	}
	if request.URL.Query().Get("setup") == "sso" && server.ssoAdmin != nil {
		if !server.canManageSSO(request) {
			server.authenticationFailure(writer, request, http.StatusForbidden, "")
			return
		}
		view.SSO.Wizard = server.newSSOWizard(request)
	}
	server.render(writer, request, pages.IntegrationsPage(view))
}

func (server *Server) integrationsView(request *http.Request, message, errorMessage string) pages.IntegrationsPageView {
	console := server.consoleView(request)
	view := pages.IntegrationsPageView{
		Console: console,
		Message: message,
		Error:   errorMessage,
	}
	view.DynamicDNS = server.dynamicDNSView(request, console.TimeDisplay)
	view.SSO = server.ssoView(request, nil)
	mcpSettings := server.config.Current().Config.MCP
	address, secure := server.mcpAddress(request.Context(), request)
	view.MCP = pages.MCPAppView{
		Configured: mcpSettings.Configured || mcpSettings.Enabled, Enabled: mcpSettings.Enabled,
		Address: address, Secure: secure, SecurityDisabled: !server.securityEnabled,
		Clustered: server.cluster != nil && server.cluster.Snapshot().Initialized,
		Tools:     len(mcpToolList(mcpSettings)),
		Sections:  mcpToolSectionViews(mcpSettings),
		Group:     server.mcpGroupView(request, mcpSettings.Tools, mcpSettings.Group),
	}
	if use := server.lastMCPUse(request.Context()); !use.At.IsZero() {
		display := requestTimeDisplay(request)
		view.MCP.LastUsed = pages.FormatShortDateTime(use.At, display, false)
		view.MCP.LastUsedBy = mcpUseSummary(use)
		now := display.In(time.Now())
		view.MCP.CallsToday = use.CallsSince(time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()))
	}
	for _, integration := range server.routerConsoles() {
		*routerView(&view, integration.kind) = server.routerAppView(request, integration, console.TimeDisplay)
	}
	return view
}

// removeSourcedRecords deletes every record an integration owns and reports how
// many went away.
func (server *Server) removeSourcedRecords(request *http.Request, source string) (int, error) {
	editor, ok := server.zones.(zoneEditor)
	if !ok {
		return 0, errors.New("zones are read-only")
	}
	removed := 0
	var changed []string
	err := editor.UpdateZones(request.Context(), func(zones *[]zone.Zone) error {
		removed, changed = 0, nil
		now := time.Now()
		for index := range *zones {
			target := &(*zones)[index]
			kept := make([]zone.Record, 0, len(target.Records))
			for _, record := range target.Records {
				if record.Source == source {
					removed++
					continue
				}
				kept = append(kept, record)
			}
			if len(kept) == len(target.Records) {
				continue
			}
			target.Records = kept
			zone.AdvanceSerial(target, now)
			changed = append(changed, target.Name)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	// Secondaries would otherwise keep serving the deleted records until
	// their SOA refresh timer runs (RFC 1996 §4.7).
	for _, name := range changed {
		server.notifyZoneChange(request.Context(), name)
	}
	return removed, nil
}

func (server *Server) renderIntegrationsMutation(writer http.ResponseWriter, request *http.Request, status int, message, errorMessage string) {
	view := server.integrationsView(request, message, errorMessage)
	writeFragmentStatus(writer, status)
	server.render(writer, request, pages.IntegrationsContent(view))
}

// mcpUseSummary says who last used the MCP server and with what, such as
// "nick with claude-code, set_records".
func mcpUseSummary(use store.MCPUse) string {
	summary := use.Username
	if summary == "" {
		summary = "Someone"
	}
	if use.Client != "" {
		summary += " with " + use.Client
	}
	if use.Tool != "" {
		summary += ", " + use.Tool
	}
	return summary
}
