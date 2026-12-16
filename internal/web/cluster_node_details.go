package web

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/drudge/sable/internal/cluster"
	"github.com/drudge/sable/internal/web/pages"
)

// clusterNodePanel fills the details panel for one node. With part=details
// it sends only the part of the panel that refreshes itself while open.
func (server *Server) clusterNodePanel(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	view := server.clusterNodeDrawerView(request, strings.TrimSpace(request.URL.Query().Get("name")))
	component := pages.ClusterNodeDrawer(view)
	if request.URL.Query().Get("part") == "details" && !view.Missing {
		component = pages.ClusterNodeDetails(view)
	}
	server.render(writer, request, component)
}

// clusterNodeDrawerView finds a node by the name or ID in its address and
// gathers the problems it has reported.
func (server *Server) clusterNodeDrawerView(request *http.Request, key string) pages.ClusterNodeDrawerView {
	view := pages.ClusterNodeDrawerView{Key: key, Missing: true}
	if server.cluster == nil || key == "" {
		return view
	}
	state := server.cluster.Snapshot()
	page := pages.ClusterPageView{Console: pages.DashboardView{TimeDisplay: requestTimeDisplay(request)}}
	populateClusterStateView(&page, state)
	server.annotateClusterDHCP(&page)
	index := slices.IndexFunc(page.Nodes, func(node pages.ClusterNodeView) bool { return node.ID == key })
	if index < 0 {
		index = slices.IndexFunc(page.Nodes, func(node pages.ClusterNodeView) bool { return node.Name == key })
	}
	if !state.Initialized || index < 0 {
		return view
	}
	view.Missing, view.Node, view.LocalRole = false, page.Nodes[index], page.LocalRole
	// Only the primary keeps what each replica reports about itself.
	view.ProblemsKnown = (view.Node.Local && server.alerts != nil) || (!view.Node.Local && state.LocalRole == cluster.RolePrimary)
	now := time.Now()
	if view.ProblemsKnown {
		for _, alert := range server.clusterNodeProblems(request.Context(), state, now)[view.Node.ID] {
			// The panel already names the node, so the title stands without the
			// alert's subject.
			problem := pages.ClusterNodeProblemView{Title: alert.Title, Detail: alert.Headline}
			if problem.Title == "" {
				problem.Title, problem.Detail = alertProblemText(alert), ""
			}
			// A replica's page paths are on its own console, not this one.
			if view.Node.Local && strings.HasPrefix(alert.Path, "/") {
				problem.Path = alert.Path
			}
			view.Problems = append(view.Problems, problem)
		}
	}
	view.Forwarders, view.ForwardersKnown = server.clusterNodeForwarders(state, view.Node, now)
	return view
}

// clusterNodeForwarders gathers one node's forwarder stats: its own when it is
// this node, or what the replica last reported when this node is the primary.
// It returns false when this node cannot see them.
func (server *Server) clusterNodeForwarders(state cluster.State, node pages.ClusterNodeView, now time.Time) ([]pages.ForwarderStatView, bool) {
	if node.Local {
		reporter, ok := server.forwarders()
		if !ok {
			return nil, false
		}
		stats := reporter.ForwarderStats()
		list := make([]pages.ForwarderStatView, 0, len(stats))
		for _, entry := range stats {
			list = append(list, forwarderStatView(entry, now))
		}
		return list, true
	}
	// Only the primary keeps what each replica reports about itself.
	if state.LocalRole != cluster.RolePrimary {
		return nil, false
	}
	reporter, ok := server.cluster.(interface {
		ReportedForwardersByNode(time.Time) map[string][]cluster.ForwarderSummary
	})
	if !ok {
		return nil, false
	}
	summaries, reported := reporter.ReportedForwardersByNode(now)[node.ID]
	if !reported {
		return nil, false
	}
	list := make([]pages.ForwarderStatView, 0, len(summaries))
	for _, entry := range summaries {
		list = append(list, clusterForwarderStatView(entry, now))
	}
	return list, true
}

// clusterForwarderStatView turns a replica's reported forwarder summary into
// the same view this node's own forwarders use.
func clusterForwarderStatView(entry cluster.ForwarderSummary, now time.Time) pages.ForwarderStatView {
	view := pages.ForwarderStatView{
		Forwarder: entry.Forwarder, Route: entry.Route, Status: entry.Status,
		Answered: entry.Answered, Timeouts: entry.Timeouts, Errors: entry.Errors,
	}
	if entry.Samples > 0 {
		view.Median, view.P95 = formatResponseTime(entry.Median), formatResponseTime(entry.P95)
	}
	if entry.LastError != "" {
		if !entry.LastErrorAt.IsZero() {
			view.LastError = "Last error " + formatApproximateDuration(now.Sub(entry.LastErrorAt)) + " ago: " + entry.LastError
		} else {
			view.LastError = entry.LastError
		}
	}
	return view
}

// clusterNodeLink is the address of a node's panel: its name, unless another
// node shares it, then its ID.
func clusterNodeLink(node cluster.Node, nodes []cluster.Node) string {
	shared := slices.ContainsFunc(nodes, func(other cluster.Node) bool { return other.ID != node.ID && other.Name == node.Name })
	if node.Name == "" || shared {
		return pages.ClusterNodePath(node.ID)
	}
	return pages.ClusterNodePath(node.Name)
}
