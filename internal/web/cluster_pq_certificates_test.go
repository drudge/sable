package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/drudge/sable/internal/cluster"
	"github.com/drudge/sable/internal/config"
)

// testPQClusterController is a primary that reports and turns on
// post-quantum certificates.
type testPQClusterController struct {
	testClusterPageController
	status  *cluster.PQCertificateStatus
	enabled *int
}

func (controller testPQClusterController) PQCertificates() (cluster.PQCertificateStatus, error) {
	return *controller.status, nil
}

func (controller testPQClusterController) EnablePQCertificates(context.Context) error {
	if len(controller.status.Outdated) > 0 {
		return cluster.ErrMembersOutdated
	}
	*controller.enabled++
	controller.status.Enabled = true
	return nil
}

func TestClusterPagePQCertificatesCard(t *testing.T) {
	t.Parallel()

	configuration := &editableTestConfiguration{snapshot: config.Snapshot{Config: config.Defaults(), Revision: 1}, baseDirectory: t.TempDir()}
	server := newDetailsPanelTestServer(t, configuration)
	state := cluster.State{
		Initialized: true, Mode: "primary-replica", ClusterID: "cluster-1", NodeID: "node-1", PrimaryID: "node-1", LocalRole: cluster.RolePrimary,
		Nodes: []cluster.Node{
			{ID: "node-1", Name: "ns1", Role: cluster.RolePrimary, State: cluster.StateOnline, SyncState: cluster.SyncCurrent},
			{ID: "node-2", Name: "ns2", Role: cluster.RoleReplica, State: cluster.StateOnline, SyncState: cluster.SyncCurrent},
		},
	}
	status := &cluster.PQCertificateStatus{
		Outdated: []string{"ns2"},
		Nodes: []cluster.PQCertificateNode{
			{ID: "node-1", Name: "ns1", State: cluster.PQCertificateClassical},
			{ID: "node-2", Name: "ns2", State: cluster.PQCertificateClassical},
		},
	}
	enabled := 0
	server.SetClusterController(testPQClusterController{
		testClusterPageController: testClusterPageController{testMCPLeadClusterController{testMCPClusterController: testMCPClusterController{state: state}}},
		status:                    status, enabled: &enabled,
	})

	page := serveRequest(server, http.MethodGet, "/cluster").Body.String()
	expectContains(t, "outdated cluster", page, "Post-Quantum Certificates", "Update ns2 to this release first.", "ECDSA only")
	if strings.Contains(page, `hx-post="/ui/cluster/pq-certificates"`) {
		t.Error("the upgrade is offered while ns2 is outdated")
	}
	if refused := serveRequest(server, http.MethodPost, "/ui/cluster/pq-certificates"); refused.Code != http.StatusUnprocessableEntity || enabled != 0 {
		t.Fatalf("enable with an outdated member = %d, enabled %d times", refused.Code, enabled)
	}

	status.Outdated = nil
	page = serveRequest(server, http.MethodGet, "/cluster").Body.String()
	expectContains(t, "ready cluster", page, `hx-post="/ui/cluster/pq-certificates"`, "Upgrade to Post-Quantum")
	response := serveRequest(server, http.MethodPost, "/ui/cluster/pq-certificates")
	if response.Code != http.StatusOK || enabled != 1 {
		t.Fatalf("enable = %d, enabled %d times", response.Code, enabled)
	}
	expectContains(t, "after enabling", response.Body.String(), "Post-quantum certificates are on.")

	status.Nodes[0].State = cluster.PQCertificateMLDSA
	page = serveRequest(server, http.MethodGet, "/cluster").Body.String()
	expectContains(t, "enabled cluster", page, "ML-DSA + ECDSA", "adds its ML-DSA certificate within a minute")
	if strings.Contains(page, `hx-post="/ui/cluster/pq-certificates"`) {
		t.Error("the upgrade is still offered once it is on")
	}
}
