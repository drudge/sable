package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"
)

// forwarderRecorder passes synchronization to the primary and remembers
// whether each heartbeat carried forwarder summaries. An older primary, when
// asked for, refuses fields it does not know, as the real endpoint does, and
// never advertises that it takes them.
type forwarderRecorder struct {
	primary *Service
	older   bool
	mu      sync.Mutex
	carried []bool
}

func (recorder *forwarderRecorder) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != syncPath {
		return serviceRoundTripper{primary: recorder.primary}.RoundTrip(request)
	}
	contents, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(contents, &fields); err != nil {
		return nil, err
	}
	_, carried := fields["forwarders"]
	recorder.mu.Lock()
	recorder.carried = append(recorder.carried, carried)
	recorder.mu.Unlock()
	if recorder.older && carried {
		return clusterTestResponse(request, http.StatusBadRequest, map[string]string{"error": "invalid cluster synchronization request"})
	}
	request.Body = io.NopCloser(bytes.NewReader(contents))
	response, err := serviceRoundTripper{primary: recorder.primary}.RoundTrip(request)
	if err != nil || !recorder.older || response.StatusCode != http.StatusOK {
		return response, err
	}
	var configuration SyncConfiguration
	if err := json.NewDecoder(response.Body).Decode(&configuration); err != nil {
		return nil, err
	}
	configuration.ForwarderProtocol = 0
	return clusterTestResponse(request, http.StatusOK, configuration)
}

func (recorder *forwarderRecorder) takeCarried() []bool {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	carried := recorder.carried
	recorder.carried = nil
	return carried
}

// forwarderCluster is a primary and a replica whose heartbeats pass through a
// recorder, with the replica able to read its forwarder stats.
func forwarderCluster(t *testing.T, older bool) (*Service, *Service, *forwarderRecorder) {
	t.Helper()
	primary, replica := joinedClusterServices(t)
	recorder := &forwarderRecorder{primary: primary, older: older}
	replica.baseHTTPClient = &http.Client{Transport: recorder}
	replica.httpClient = replica.baseHTTPClient
	replica.clientsMu.Lock()
	clear(replica.memberClients)
	replica.clientsMu.Unlock()
	replica.SetLocalForwarders(func(time.Time) []ForwarderSummary {
		return []ForwarderSummary{{
			Forwarder: "1.1.1.1", Route: "default", Status: "ok",
			Answered: 42, Median: 2 * time.Millisecond, P95: 9 * time.Millisecond, Samples: 40,
		}}
	})
	return primary, replica, recorder
}

// A replica that reads its forwarder stats sends them once the primary
// advertises it takes them, the primary keeps them per node, and an unchanged
// summary is not repeated before the interval passes.
func TestForwarderHeartbeatProtocolAndDelivery(t *testing.T) {
	t.Parallel()
	primary, replica, recorder := forwarderCluster(t, false)

	synchronize(t, replica, 1)
	if replica.forwarderPrimaryID != primary.nodeID {
		t.Fatalf("the replica negotiated with primary %q, want %q", replica.forwarderPrimaryID, primary.nodeID)
	}
	replica.gatherLocalForwardersOnce(context.Background(), time.Now())
	synchronize(t, replica, 2)
	if carried := recorder.takeCarried(); len(carried) != 3 || carried[0] || !carried[1] || carried[2] {
		t.Fatalf("heartbeats carried forwarders %v, want only the one after the read", carried)
	}
	reported := primary.ReportedForwardersByNode(time.Now())
	if len(reported) != 1 {
		t.Fatalf("the lead holds summaries for %d nodes, want 1: %+v", len(reported), reported)
	}
	summaries := reported[replica.nodeID]
	if len(summaries) != 1 || summaries[0].Forwarder != "1.1.1.1" || summaries[0].Status != "ok" || summaries[0].Answered != 42 {
		t.Fatalf("the lead holds %+v, want the replica's one summary", summaries)
	}
	// An immediate third sync has nothing changed to carry.
	synchronize(t, replica, 1)
	if carried := recorder.takeCarried(); len(carried) != 1 || carried[0] {
		t.Fatalf("an unchanged summary was carried again immediately: %v", carried)
	}
}

// A replica never sends forwarder summaries to a primary that does not take
// them, and syncing with one stays free of error.
func TestForwarderHeartbeatOmittedForOlderPrimary(t *testing.T) {
	t.Parallel()
	primary, replica, recorder := forwarderCluster(t, true)
	synchronize(t, replica, 1)
	replica.gatherLocalForwardersOnce(context.Background(), time.Now())
	synchronize(t, replica, 2)
	for _, carried := range recorder.takeCarried() {
		if carried {
			t.Fatal("a heartbeat carried forwarders to a primary that does not take them")
		}
	}
	if reported := primary.ReportedForwardersByNode(time.Now()); len(reported) != 0 {
		t.Fatalf("the lead holds forwarder summaries it should not have: %+v", reported)
	}
}

// joinOldForwarderReplica joins a replica that predates forwarder stats to
// primary. It reads no forwarder stats, and its heartbeats pass through a
// recorder that drops the primary's forwarder_protocol advertisement, as an
// old build ignores the field it does not know.
func joinOldForwarderReplica(t *testing.T, primary *Service, name, address string) (*Service, *forwarderRecorder) {
	t.Helper()
	token, err := primary.CreateEnrollmentToken(context.Background(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	recorder := &forwarderRecorder{primary: primary, older: true}
	replica, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: name, AdvertiseURL: "https://" + name + ".example:5380",
		HTTPClient: &http.Client{Transport: recorder},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Join(context.Background(), JoinOptions{PrimaryURL: primary.advertiseURL, Token: token.Token, Addresses: []string{address}}); err != nil {
		t.Fatal(err)
	}
	return replica, recorder
}

// expectHealthyMember fails unless the primary sees nodeID online and current.
func expectHealthyMember(t *testing.T, primary *Service, nodeID string) {
	t.Helper()
	for _, node := range primary.Snapshot().Nodes {
		if node.ID != nodeID {
			continue
		}
		if node.State != StateOnline || node.SyncState != SyncCurrent {
			t.Fatalf("the lead sees %s as %s/%s, want online/current", node.Name, node.State, node.SyncState)
		}
		return
	}
	t.Fatalf("the lead has no member %s", nodeID)
}

// A new primary keeps syncing an old replica that never sends forwarder
// stats: every heartbeat succeeds, none carries forwarders, the replica stays
// online and current, and the lead holds no forwarder entry for it.
func TestForwarderStatsAbsentFromOldReplica(t *testing.T) {
	t.Parallel()
	primary, err := Open(Options{DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	old, recorder := joinOldForwarderReplica(t, primary, "dns-2", "192.0.2.2")

	synchronize(t, old, 4)
	if old.forwarderPrimaryID != "" {
		t.Fatalf("the old replica negotiated forwarder stats with %q", old.forwarderPrimaryID)
	}
	if carried := recorder.takeCarried(); len(carried) != 4 || slices.Contains(carried, true) {
		t.Fatalf("heartbeats carried forwarders %v, want four without", carried)
	}
	expectHealthyMember(t, primary, old.nodeID)
	if reported := primary.ReportedForwardersByNode(time.Now()); len(reported) != 0 {
		t.Fatalf("the lead holds forwarder summaries for a replica that never sent any: %+v", reported)
	}
}

// In a mixed cluster the lead keeps the new replica's forwarder stats and has
// no entry, rather than a failing one, for the old replica beside it.
func TestForwarderStatsMixedVersionReplicas(t *testing.T) {
	t.Parallel()
	primary, replica, recorder := forwarderCluster(t, false)
	old, oldRecorder := joinOldForwarderReplica(t, primary, "dns-3", "192.0.2.3")

	synchronize(t, replica, 1)
	replica.gatherLocalForwardersOnce(context.Background(), time.Now())
	for range 3 {
		synchronize(t, replica, 1)
		synchronize(t, old, 1)
	}
	if carried := recorder.takeCarried(); !slices.Contains(carried, true) {
		t.Fatalf("the new replica never carried forwarders: %v", carried)
	}
	if carried := oldRecorder.takeCarried(); slices.Contains(carried, true) {
		t.Fatalf("the old replica carried forwarders: %v", carried)
	}
	expectHealthyMember(t, primary, replica.nodeID)
	expectHealthyMember(t, primary, old.nodeID)
	reported := primary.ReportedForwardersByNode(time.Now())
	if _, found := reported[old.nodeID]; found {
		t.Fatalf("the lead holds an entry for the old replica: %+v", reported[old.nodeID])
	}
	if summaries := reported[replica.nodeID]; len(reported) != 1 || len(summaries) != 1 || summaries[0].Forwarder != "1.1.1.1" {
		t.Fatalf("the lead holds %+v, want only the new replica's one summary", reported)
	}
}
