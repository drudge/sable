package web

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/drudge/sable/internal/cluster"
	"github.com/drudge/sable/internal/config"
)

// testClusterForwarderController is a lead that also reports what each replica
// last sent about its forwarders, the way a real primary does.
type testClusterForwarderController struct {
	testClusterPageController
	reportedForwarders map[string][]cluster.ForwarderSummary
}

func (controller testClusterForwarderController) ReportedForwardersByNode(time.Time) map[string][]cluster.ForwarderSummary {
	return controller.reportedForwarders
}

func forwarderTestServer(t *testing.T, state cluster.State, reported map[string][]cluster.ForwarderSummary) *Server {
	t.Helper()
	configuration := &editableTestConfiguration{snapshot: config.Snapshot{Config: config.Defaults(), Revision: 1}, baseDirectory: t.TempDir()}
	server := newDetailsPanelTestServer(t, configuration)
	server.SetClusterController(testClusterForwarderController{
		testClusterPageController: testClusterPageController{
			testMCPLeadClusterController: testMCPLeadClusterController{
				testMCPClusterController: testMCPClusterController{state: state},
			},
		},
		reportedForwarders: reported,
	})
	return server
}

func forwarderTestState(replicaState cluster.NodeState) cluster.State {
	return cluster.State{
		Initialized: true, Mode: "primary-replica", ClusterID: "cluster-1", NodeID: "node-1", PrimaryID: "node-1", LocalRole: cluster.RolePrimary,
		Nodes: []cluster.Node{
			{ID: "node-1", Name: "ns1", Role: cluster.RolePrimary, State: cluster.StateOnline, SyncState: cluster.SyncCurrent},
			{ID: "node-2", Name: "ns2", Role: cluster.RoleReplica, State: replicaState, SyncState: cluster.SyncCurrent},
		},
	}
}

// A node's panel shows how each of its forwarders has been answering: its own
// stats when it is this node, or what the replica last reported when this node
// is the primary. Test Forwarders stays on the Settings page.
func TestClusterNodeForwarders(t *testing.T) {
	t.Parallel()
	now := time.Now()

	t.Run("primary views a replica with reported forwarders", func(t *testing.T) {
		reported := map[string][]cluster.ForwarderSummary{
			"node-2": {
				{Forwarder: "1.1.1.1", Status: "ok", Answered: 42, Median: 3 * time.Millisecond, P95: 9 * time.Millisecond, Samples: 100, Timeouts: 1, Errors: 2},
				{Forwarder: "tls://dns.quad9.net", Route: "example.com", Status: "cooling", Answered: 5, Median: 25 * time.Millisecond, P95: 40 * time.Millisecond, Samples: 50, LastError: "i/o timeout", LastErrorAt: now.Add(-time.Hour)},
			},
		}
		server := forwarderTestServer(t, forwarderTestState(cluster.StateOnline), reported)
		for _, target := range []string{"/ui/cluster/node?name=ns2", "/ui/cluster/node?name=ns2&part=details"} {
			body := serveRequest(server, http.MethodGet, target).Body.String()
			expectContains(t, target, body,
				"DNS forwarders", `class="query-detail-answer cluster-node-forwarders"`,
				"1.1.1.1", "Answering", "42", "3.0 ms", "9.0 ms", "1 timeout, 2 errors",
				"tls://dns.quad9.net", "for example.com", "Tried last", "25 ms", "40 ms",
				"Last error 1h ago: i/o timeout",
			)
			if strings.Contains(body, "Test Forwarders") || strings.Contains(body, `hx-post="/ui/settings/forwarders/test"`) {
				t.Errorf("%s offers a Test Forwarders button", target)
			}
		}
	})

	t.Run("a replica that reported no forwarders", func(t *testing.T) {
		server := forwarderTestServer(t, forwarderTestState(cluster.StateOnline), map[string][]cluster.ForwarderSummary{"node-2": {}})
		body := serveRequest(server, http.MethodGet, "/ui/cluster/node?name=ns2").Body.String()
		expectContains(t, "empty report", body, "DNS forwarders", "No forwarders configured on this node.")
	})

	t.Run("an online replica that has not reported yet", func(t *testing.T) {
		server := forwarderTestServer(t, forwarderTestState(cluster.StateOnline), nil)
		body := serveRequest(server, http.MethodGet, "/ui/cluster/node?name=ns2").Body.String()
		expectContains(t, "not reported", body, "DNS forwarders", "This node hasn&#39;t reported forwarder stats yet.")
	})

	t.Run("an old replica beside one that reported", func(t *testing.T) {
		state := forwarderTestState(cluster.StateOnline)
		state.Nodes = append(state.Nodes, cluster.Node{ID: "node-3", Name: "ns3", Role: cluster.RoleReplica, State: cluster.StateOnline, SyncState: cluster.SyncCurrent})
		reported := map[string][]cluster.ForwarderSummary{"node-2": {{Forwarder: "1.1.1.1", Status: "ok", Answered: 42, Samples: 40}}}
		server := forwarderTestServer(t, state, reported)
		body := serveRequest(server, http.MethodGet, "/ui/cluster/node?name=ns3").Body.String()
		expectContains(t, "old replica", body, "DNS forwarders", "This node hasn&#39;t reported forwarder stats yet.")
		if strings.Contains(body, "1.1.1.1") || strings.Contains(body, "Last error") {
			t.Error("the old replica's panel shows another node's forwarders or an error")
		}
	})

	t.Run("an unreachable replica", func(t *testing.T) {
		server := forwarderTestServer(t, forwarderTestState(cluster.StateUnreachable), nil)
		body := serveRequest(server, http.MethodGet, "/ui/cluster/node?name=ns2").Body.String()
		expectContains(t, "unreachable", body, "DNS forwarders", "This node hasn&#39;t reported in lately, so its forwarder stats are unknown.")
	})

	t.Run("this node without a forwarder reporter", func(t *testing.T) {
		server := forwarderTestServer(t, forwarderTestState(cluster.StateOnline), nil)
		body := serveRequest(server, http.MethodGet, "/ui/cluster/node?name=ns1").Body.String()
		expectContains(t, "local node", body, "DNS forwarders", "Forwarder stats are unavailable on this node.")
	})

	t.Run("a replica viewing the primary", func(t *testing.T) {
		state := forwarderTestState(cluster.StateOnline)
		state.NodeID, state.LocalRole = "node-2", cluster.RoleReplica
		server := forwarderTestServer(t, state, nil)
		body := serveRequest(server, http.MethodGet, "/ui/cluster/node?name=ns1").Body.String()
		expectContains(t, "replica view", body, "DNS forwarders", "Only the primary hears about other nodes&#39; forwarder stats. Check them there.")
	})
}
