package cluster

import "testing"

// A replica can build a heartbeat in the window after its manifest stops
// naming it (it was removed, or a newer manifest has not listed it yet). That
// used to index the node list at -1 and panic the heartbeat loop.
func TestReplicaHeartbeatSurvivesAManifestWithoutItself(t *testing.T) {
	_, _, replica, _ := fencingCluster(t)
	primaryID := replica.Snapshot().PrimaryID
	replica.mu.Lock()
	defer replica.mu.Unlock()
	primary, found := manifestMember(replica.manifest, primaryID)
	if !found {
		t.Fatal("replica's manifest does not name the primary")
	}
	nodes := replica.manifest.Nodes[:0:0]
	for _, node := range replica.manifest.Nodes {
		if node.ID != replica.nodeID {
			nodes = append(nodes, node)
		}
	}
	replica.manifest.Nodes = nodes
	heartbeat, _, _ := replica.primaryHeartbeatLocked(nil, primary, found)
	if heartbeat.NodeID != replica.nodeID {
		t.Fatalf("heartbeat node = %q; want %q", heartbeat.NodeID, replica.nodeID)
	}
}
