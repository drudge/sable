package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drudge/sable/internal/certificates"
)

func TestValidatePrimaryURLRejectsMalformedHostname(t *testing.T) {
	t.Parallel()
	if _, err := validatePrimaryURL("https://localhoist;5443"); err == nil || !strings.Contains(err.Error(), "valid hostname") {
		t.Fatalf("malformed primary URL error = %v", err)
	}
	for _, value := range []string{"https://localhost:5443", "https://dns-1.example.test:5443", "https://127.0.0.1:5443", "https://[::1]:5443"} {
		if _, err := validatePrimaryURL(value); err != nil {
			t.Errorf("valid primary URL %q: %v", value, err)
		}
	}
}

func TestNodeIdentityPersistsAcrossOpen(t *testing.T) {
	directory := t.TempDir()
	first, err := Open(Options{DataDirectory: directory, NodeName: "dns-1"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := Open(Options{DataDirectory: directory, NodeName: "dns-1"})
	if err != nil {
		t.Fatal(err)
	}
	if first.Snapshot().NodeID != second.Snapshot().NodeID {
		t.Fatal("node identity changed across restart")
	}
	info, err := os.Stat(filepath.Join(directory, identityFileName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("node identity permissions: info=%v error=%v", info, err)
	}
}

func TestCloseStopsAndJoinsMonitoring(t *testing.T) {
	t.Parallel()

	service, err := Open(Options{DataDirectory: t.TempDir(), NodeName: "dns-1"})
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	service.StartMonitoring(context.Background())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := service.Close(ctx); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	select {
	case <-service.monitorDone:
	default:
		t.Fatal("Close() returned before the monitoring worker stopped")
	}
	if err := service.Close(ctx); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
}

func TestCloseBeforeMonitoringPreventsWorkerStart(t *testing.T) {
	t.Parallel()

	service, err := Open(Options{DataDirectory: t.TempDir(), NodeName: "dns-1"})
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if err := service.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	service.StartMonitoring(context.Background())

	service.monitorLifecycleMu.Lock()
	done := service.monitorDone
	service.monitorLifecycleMu.Unlock()
	if done != nil {
		t.Fatal("StartMonitoring() started a worker after Close()")
	}
}

func TestNormalizeAddressesAcceptsOptionalDNSPort(t *testing.T) {
	t.Parallel()
	addresses, err := normalizeAddresses([]string{"127.0.0.1:8054", "[2001:db8::53]:5353", "192.0.2.53"})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"127.0.0.1:8054", "192.0.2.53", "[2001:db8::53]:5353"} {
		if !slices.Contains(addresses, expected) {
			t.Errorf("addresses %#v do not contain %q", addresses, expected)
		}
	}
	if _, err := normalizeAddresses([]string{"dns.example:53"}); err == nil || !strings.Contains(err.Error(), "optional port") {
		t.Fatalf("hostname address error = %v", err)
	}
}

func TestEffectiveDNSAddressesAddsNonstandardListenerPort(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name      string
		addresses []string
		listeners []string
		expected  string
	}{
		{name: "matching IPv4 listener", addresses: []string{"127.0.0.1"}, listeners: []string{"127.0.0.1:8054"}, expected: "127.0.0.1:8054"},
		{name: "wildcard listener", addresses: []string{"192.0.2.53"}, listeners: []string{"0.0.0.0:5353"}, expected: "192.0.2.53:5353"},
		{name: "explicit port wins", addresses: []string{"127.0.0.1:9953"}, listeners: []string{"127.0.0.1:8054"}, expected: "127.0.0.1:9953"},
		{name: "standard port remains concise", addresses: []string{"192.0.2.53"}, listeners: []string{"0.0.0.0:53"}, expected: "192.0.2.53"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			actual := effectiveDNSAddresses(test.addresses, test.listeners)
			if len(actual) != 1 || actual[0] != test.expected {
				t.Fatalf("effectiveDNSAddresses() = %#v, want %q", actual, test.expected)
			}
		})
	}
}

func TestHeartbeatRefreshesReplicaDNSServiceEndpoint(t *testing.T) {
	primary, err := Open(Options{DataDirectory: t.TempDir(), NodeName: "ns1", AdvertiseURL: "https://ns1.example:5443"})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replicaID := "11111111-1111-4111-8111-111111111111"
	if _, err := primary.Enroll(context.Background(), JoinRequest{
		Token: token.Token, NodeID: replicaID, Name: "ns2",
		AdvertiseURL: "https://ns2.example:5444", Addresses: []string{"127.0.0.1"}, Version: "dev",
	}); err != nil {
		t.Fatal(err)
	}
	before := primary.Snapshot().Generation
	heartbeat := Heartbeat{
		NodeID: replicaID, Name: "ns2", AdvertiseURL: "https://ns2.example:5444",
		Addresses: []string{"127.0.0.1:8054"}, Version: "dev",
		AppliedGeneration: before, SentAt: time.Now(), UpSince: time.Now().Add(-time.Minute),
	}
	if _, err := primary.Synchronize(context.Background(), heartbeat, heartbeatSignature(primary.manifest.StatusKey, heartbeat)); err != nil {
		t.Fatal(err)
	}
	after := primary.Snapshot()
	if after.Generation != before+1 {
		t.Fatalf("generation = %d, want %d", after.Generation, before+1)
	}
	index := slices.IndexFunc(after.Nodes, func(node Node) bool { return node.ID == replicaID })
	if index < 0 || len(after.Nodes[index].Addresses) != 1 || after.Nodes[index].Addresses[0] != "127.0.0.1:8054" {
		t.Fatalf("replica addresses = %#v", after.Nodes)
	}
}

func TestInitializePersistsPrimaryManifest(t *testing.T) {
	directory := t.TempDir()
	startedAt := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	service, err := Open(Options{
		DataDirectory: directory, NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380/",
		Version: "0.1.0", StartedAt: startedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Initialize(context.Background(), "CLUSTER.EXAMPLE.", []string{"2001:db8::1", "192.0.2.10", "192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	state := service.Snapshot()
	if !state.Initialized || state.ClusterDomain != "cluster.example" || state.Generation != 1 || state.Mode != "primary-replica" {
		t.Fatalf("unexpected state: %#v", state)
	}
	if state.PrimaryID != state.NodeID || state.LocalRole != RolePrimary || state.Connected != 1 || state.Synchronized != 1 {
		t.Fatalf("unexpected primary state: %#v", state)
	}
	if len(state.Nodes) != 1 || state.Nodes[0].Role != RolePrimary || state.Nodes[0].AppliedGeneration != 1 || state.Nodes[0].SyncState != SyncCurrent {
		t.Fatalf("unexpected nodes: %#v", state.Nodes)
	}
	if got := state.Nodes[0].Addresses; len(got) != 2 || got[0] != "192.0.2.10" || got[1] != "2001:db8::1" {
		t.Fatalf("addresses = %#v", got)
	}
	reopened, err := Open(Options{DataDirectory: directory, NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Snapshot().ClusterID != state.ClusterID || reopened.Snapshot().Generation != 1 {
		t.Fatal("cluster manifest did not persist")
	}
	if err := reopened.Initialize(context.Background(), "other.example", []string{"192.0.2.20"}); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("second Initialize() error = %v", err)
	}
}

func TestEnrollmentCreatesReplicaAndTokenIsSingleUse(t *testing.T) {
	directory := t.TempDir()
	primary, err := Open(Options{DataDirectory: directory, NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filepath.Join(directory, enrollmentFileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), token.Token) {
		t.Fatal("enrollment token was stored in plaintext")
	}
	nodeID, _ := newID()
	joined, err := primary.Enroll(context.Background(), JoinRequest{
		Token: token.Token, NodeID: nodeID, Name: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		Addresses: []string{"192.0.2.2"}, Version: "0.1.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if joined.Generation != 2 || joined.PrimaryID != primary.nodeID || len(joined.Members) != 2 {
		t.Fatalf("enrollment response = %#v", joined)
	}
	index := slices.IndexFunc(primary.Snapshot().Nodes, func(node Node) bool { return node.ID == nodeID })
	if index < 0 || primary.Snapshot().Nodes[index].Role != RoleReplica {
		t.Fatalf("replica missing after enrollment: %#v", primary.Snapshot())
	}
	otherID, _ := newID()
	_, err = primary.Enroll(context.Background(), JoinRequest{
		Token: token.Token, NodeID: otherID, Name: "dns-3", AdvertiseURL: "https://dns-3.example:5380", Addresses: []string{"192.0.2.3"},
	})
	if !errors.Is(err, ErrInvalidEnrollment) {
		t.Fatalf("reused token error = %v", err)
	}
}

func TestEnrollmentRefusesAnOlderNodeAndKeepsTheToken(t *testing.T) {
	primary, err := Open(Options{DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380", Version: "1.8.0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380", Version: "1.7.2",
		HTTPClient: &http.Client{Transport: serviceRoundTripper{primary: primary}},
	})
	if err != nil {
		t.Fatal(err)
	}
	join := JoinOptions{PrimaryURL: "https://dns-1.example:5380", Token: token.Token, Addresses: []string{"192.0.2.2"}}
	err = replica.Join(context.Background(), join)
	if err == nil || !strings.Contains(err.Error(), "runs Sable 1.7.2, older than the primary's 1.8.0; update it to 1.8.0 or later") {
		t.Fatalf("older node join error = %v", err)
	}
	if replica.Snapshot().Initialized || len(primary.Snapshot().Nodes) != 1 {
		t.Fatal("a refused join changed membership")
	}
	// After the update, the same token still works.
	replica.version = "1.8.0"
	if err := replica.Join(context.Background(), join); err != nil {
		t.Fatalf("updated node join: %v", err)
	}
}

func TestEnrollmentRejectsClaimingPrimaryNodeID(t *testing.T) {
	directory := t.TempDir()
	primary, err := Open(Options{DataDirectory: directory, NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	_, err = primary.Enroll(context.Background(), JoinRequest{
		Token: token.Token, NodeID: primary.nodeID, Name: "attacker",
		AdvertiseURL: "https://attacker.example:5380", Addresses: []string{"192.0.2.9"}, Version: "0.1.0",
	})
	if err == nil {
		t.Fatal("Enroll accepted a request claiming the primary node id")
	}
	state := primary.Snapshot()
	if state.LocalRole != RolePrimary || state.PrimaryID != primary.nodeID {
		t.Fatalf("primary was demoted by the rejected enrollment: %#v", state)
	}
	if len(state.Nodes) != 1 || state.Nodes[0].AdvertiseURL != "https://dns-1.example:5380" {
		t.Fatalf("primary manifest entry was mutated: %#v", state.Nodes)
	}
}

func TestRefreshPrimaryStateHealsDemotedPrimaryRole(t *testing.T) {
	directory := t.TempDir()
	primary, err := Open(Options{DataDirectory: directory, NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}

	// Simulate a manifest whose primary entry was flipped to replica. Nothing
	// but refreshPrimaryState restores it, so it must repair the role itself.
	primary.mu.Lock()
	primary.manifest.Nodes[0].Role = RoleReplica
	primary.mu.Unlock()

	if err := primary.refreshPrimaryState(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state := primary.Snapshot(); state.LocalRole != RolePrimary || state.Nodes[0].Role != RolePrimary {
		t.Fatalf("primary role was not healed: %#v", state)
	}
}

func TestSynchronizeRejectsUnauthenticatedHeartbeatBeforeCapture(t *testing.T) {
	replicator := &controlledStateReplicator{}
	service, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380", Replicator: replicator,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	replicator.captureCalls.Store(0)
	heartbeat := Heartbeat{NodeID: "remote-node", SentAt: time.Now(), UpSince: time.Now()}
	if _, err := service.Synchronize(context.Background(), heartbeat, "invalid"); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("unauthenticated Synchronize() error = %v, want signature error", err)
	}
	if got := replicator.captureCalls.Load(); got != 0 {
		t.Fatalf("unauthenticated heartbeat captures = %d, want 0", got)
	}
}

func TestSynchronizeRejectsReplayBeforeCapture(t *testing.T) {
	replicator := &controlledStateReplicator{}
	service, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380", Replicator: replicator,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := service.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const memberID = "11111111-1111-4111-8111-111111111111"
	if _, err := service.Enroll(context.Background(), JoinRequest{
		Token: token.Token, NodeID: memberID, Name: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		Addresses: []string{"192.0.2.2"}, Version: "dev",
	}); err != nil {
		t.Fatal(err)
	}
	heartbeat := Heartbeat{NodeID: memberID, SentAt: time.Now(), UpSince: time.Now().Add(-time.Minute)}
	signature := heartbeatSignature(service.manifest.StatusKey, heartbeat)
	if _, err := service.Synchronize(context.Background(), heartbeat, signature); err != nil {
		t.Fatalf("initial Synchronize() error = %v", err)
	}
	replicator.captureCalls.Store(0)
	if _, err := service.Synchronize(context.Background(), heartbeat, signature); err == nil || !strings.Contains(err.Error(), "stale or replayed") {
		t.Fatalf("replayed Synchronize() error = %v, want stale heartbeat error", err)
	}
	if got := replicator.captureCalls.Load(); got != 0 {
		t.Fatalf("replayed heartbeat captures = %d, want 0", got)
	}
}

func TestRefreshPrimaryStateSkipsUninitializedAndReplica(t *testing.T) {
	replicator := &controlledStateReplicator{}
	service, err := Open(Options{DataDirectory: t.TempDir(), Replicator: replicator})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.refreshPrimaryState(context.Background()); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("uninitialized refresh error = %v, want not initialized", err)
	}
	if got := replicator.captureCalls.Load(); got != 0 {
		t.Fatalf("uninitialized captures = %d, want 0", got)
	}
	if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	service.mu.Lock()
	service.manifest.PrimaryID = "another-node"
	service.mu.Unlock()
	replicator.captureCalls.Store(0)
	if err := service.refreshPrimaryState(context.Background()); err != nil {
		t.Fatalf("replica refresh error = %v", err)
	}
	if got := replicator.captureCalls.Load(); got != 0 {
		t.Fatalf("replica captures = %d, want 0", got)
	}
}

func TestRefreshPrimaryStateSingleFlight(t *testing.T) {
	for _, callers := range []int{1, 3, 10} {
		t.Run(fmt.Sprintf("callers-%d", callers), func(t *testing.T) {
			replicator := &controlledStateReplicator{}
			service, err := Open(Options{
				DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380", Replicator: replicator,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
				t.Fatal(err)
			}
			replicator.captureCalls.Store(0)
			replicator.captureStarted = make(chan struct{})
			replicator.captureRelease = make(chan struct{})
			leaderDone := make(chan error, 1)
			go func() { leaderDone <- service.refreshPrimaryState(context.Background()) }()
			select {
			case <-replicator.captureStarted:
			case <-time.After(time.Second):
				t.Fatal("single-flight leader did not start")
			}
			errorsByCaller := make([]error, callers)
			var wait sync.WaitGroup
			waitersObserved := make([]chan struct{}, 0, callers-1)
			wait.Add(callers - 1)
			for index := 1; index < callers; index++ {
				observed := make(chan struct{})
				waitersObserved = append(waitersObserved, observed)
				go func(index int) {
					defer wait.Done()
					errorsByCaller[index] = service.refreshPrimaryState(&observedWaitContext{Context: context.Background(), observed: observed})
				}(index)
			}
			for _, observed := range waitersObserved {
				select {
				case <-observed:
				case <-time.After(time.Second):
					t.Fatal("single-flight waiter did not start")
				}
			}
			if got := replicator.captureCalls.Load(); got != 1 {
				t.Fatalf("overlapping captures = %d, want 1", got)
			}
			close(replicator.captureRelease)
			errorsByCaller[0] = <-leaderDone
			wait.Wait()
			if got := replicator.captureCalls.Load(); got != 1 {
				t.Fatalf("overlapping captures after release = %d, want 1", got)
			}
			for index, err := range errorsByCaller {
				if err != nil {
					t.Errorf("caller %d refresh error = %v", index, err)
				}
			}
		})
	}
}

func TestRefreshPrimaryStateWaiterCancellationAndFailureRetry(t *testing.T) {
	replicator := &controlledStateReplicator{}
	service, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380", Replicator: replicator,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	replicator.captureCalls.Store(0)
	replicator.captureStarted = make(chan struct{})
	replicator.captureRelease = make(chan struct{})
	leaderDone := make(chan error, 1)
	go func() { leaderDone <- service.refreshPrimaryState(context.Background()) }()
	select {
	case <-replicator.captureStarted:
	case <-time.After(time.Second):
		t.Fatal("leader capture did not start")
	}
	waitContext, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := service.refreshPrimaryState(waitContext); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled waiter error = %v, want deadline exceeded", err)
	}
	close(replicator.captureRelease)
	if err := <-leaderDone; err != nil {
		t.Fatalf("leader refresh error = %v", err)
	}
	if got := replicator.captureCalls.Load(); got != 1 {
		t.Fatalf("capture calls after canceled waiter = %d, want 1", got)
	}

	replicator.captureStarted = nil
	replicator.captureRelease = nil
	replicator.failCapture.Store(true)
	if err := service.refreshPrimaryState(context.Background()); err == nil || !strings.Contains(err.Error(), "capture cluster state") {
		t.Fatalf("failed refresh error = %v, want capture error", err)
	}
	if err := service.refreshPrimaryState(context.Background()); err != nil {
		t.Fatalf("retry refresh error = %v", err)
	}
	if got := replicator.captureCalls.Load(); got != 3 {
		t.Fatalf("capture calls after retry = %d, want 3", got)
	}
}

func TestRefreshPrimaryStatePublishesChangedCaptureOnNextCall(t *testing.T) {
	replicator := &controlledStateReplicator{}
	service, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380", Replicator: replicator,
	})
	if err != nil {
		t.Fatal(err)
	}
	replicator.replace([]byte(`{"state":"one"}`))
	if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	initial := service.Snapshot()
	replicator.replace([]byte(`{"state":"two"}`))
	if err := service.refreshPrimaryState(context.Background()); err != nil {
		t.Fatal(err)
	}
	updated := service.Snapshot()
	if updated.Generation != initial.Generation+1 || updated.Generation == 0 || updated.ClusterID != initial.ClusterID {
		t.Fatalf("changed capture publication = %#v, want next generation", updated)
	}
	if updatedNodes := updated.Nodes; len(updatedNodes) != 1 || updatedNodes[0].Role != RolePrimary {
		t.Fatalf("published membership = %#v", updatedNodes)
	}
}

func TestRefreshPrimaryStateDoesNotPublishAfterDemotionDuringCapture(t *testing.T) {
	replicator := &controlledStateReplicator{}
	service, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380", Replicator: replicator,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	initial := service.Snapshot()
	replicator.captureStarted = make(chan struct{})
	replicator.captureRelease = make(chan struct{})
	refreshDone := make(chan error, 1)
	go func() { refreshDone <- service.refreshPrimaryState(context.Background()) }()
	select {
	case <-replicator.captureStarted:
	case <-time.After(time.Second):
		t.Fatal("capture did not start")
	}
	service.mu.Lock()
	service.manifest.PrimaryID = "promoted-node"
	service.mu.Unlock()
	close(replicator.captureRelease)
	if err := <-refreshDone; err != nil {
		t.Fatalf("demoted refresh error = %v", err)
	}
	if current := service.Snapshot(); current.Generation != initial.Generation {
		t.Fatalf("demoted capture changed generation from %d to %d", initial.Generation, current.Generation)
	}
}

func TestSynchronizeReturnsRemovedAfterMembershipChangesDuringCapture(t *testing.T) {
	replicator := &controlledStateReplicator{}
	service, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380", Replicator: replicator,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := service.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	const memberID = "11111111-1111-4111-8111-111111111111"
	if _, err := service.Enroll(context.Background(), JoinRequest{
		Token: token.Token, NodeID: memberID, Name: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		Addresses: []string{"192.0.2.2"}, Version: "dev",
	}); err != nil {
		t.Fatal(err)
	}
	heartbeat := Heartbeat{NodeID: memberID, SentAt: time.Now(), UpSince: time.Now().Add(-time.Minute)}
	signature := heartbeatSignature(service.manifest.StatusKey, heartbeat)
	replicator.captureStarted = make(chan struct{})
	replicator.captureRelease = make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, err := service.Synchronize(context.Background(), heartbeat, signature)
		result <- err
	}()
	select {
	case <-replicator.captureStarted:
	case <-time.After(time.Second):
		t.Fatal("synchronization capture did not start")
	}
	service.mu.Lock()
	service.manifest.Nodes = slices.DeleteFunc(service.manifest.Nodes, func(node member) bool { return node.ID == memberID })
	service.mu.Unlock()
	close(replicator.captureRelease)
	if err := <-result; !errors.Is(err, ErrNodeRemoved) {
		t.Fatalf("removed synchronization error = %v, want node removed", err)
	}
}

func BenchmarkRefreshPrimaryStateOverlapping(b *testing.B) {
	for _, callers := range []int{1, 3, 10} {
		b.Run(fmt.Sprintf("callers-%d", callers), func(b *testing.B) {
			replicator := &controlledStateReplicator{}
			service, err := Open(Options{
				DataDirectory: b.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380", Replicator: replicator,
			})
			if err != nil {
				b.Fatal(err)
			}
			if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
				b.Fatal(err)
			}
			replicator.captureCalls.Store(0)
			b.ResetTimer()
			for b.Loop() {
				replicator.captureStarted = make(chan struct{})
				replicator.captureRelease = make(chan struct{})
				replicator.startOnce = sync.Once{}
				leaderDone := make(chan error, 1)
				go func() { leaderDone <- service.refreshPrimaryState(context.Background()) }()
				<-replicator.captureStarted
				errorsByCaller := make([]error, callers)
				var wait sync.WaitGroup
				waitersObserved := make([]chan struct{}, 0, callers-1)
				wait.Add(callers - 1)
				for index := 1; index < callers; index++ {
					observed := make(chan struct{})
					waitersObserved = append(waitersObserved, observed)
					go func(index int) {
						defer wait.Done()
						errorsByCaller[index] = service.refreshPrimaryState(&observedWaitContext{Context: context.Background(), observed: observed})
					}(index)
				}
				for _, observed := range waitersObserved {
					<-observed
				}
				close(replicator.captureRelease)
				errorsByCaller[0] = <-leaderDone
				wait.Wait()
				for _, err := range errorsByCaller {
					if err != nil {
						b.Fatal(err)
					}
				}
			}
			if got := replicator.captureCalls.Load(); got != int32(b.N) {
				b.Fatalf("captures = %d, want %d", got, b.N)
			}
			b.ReportMetric(float64(replicator.captureCalls.Load())/float64(b.N), "captures/op")
		})
	}
}

func TestPrivateClusterCATrustIsBundledAndPersistsOnReplica(t *testing.T) {
	primaryDirectory := t.TempDir()
	certificateManager := certificates.New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), primaryDirectory)
	generated, err := certificateManager.GenerateClusterPKI(context.Background(), certificates.ClusterPKIOptions{
		NodeName: "dns-1", Names: []string{"127.0.0.1"}, StorageDirectory: "pki", ValidFor: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := Open(Options{
		DataDirectory: primaryDirectory,
		NodeName:      "dns-1", AdvertiseURL: "https://127.0.0.1:5443",
		TrustAnchorFile: filepath.Join(primaryDirectory, generated.CAFile),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token.Token, enrollmentBundlePrefix) {
		t.Fatalf("enrollment token does not carry private trust: %q", token.Token)
	}
	rawToken, trustAnchor, err := decodeEnrollmentBundle(token.Token)
	if err != nil || rawToken == token.Token || len(trustAnchor) == 0 {
		t.Fatalf("decode enrollment bundle: token=%q trust=%d error=%v", rawToken, len(trustAnchor), err)
	}
	certificatePEM, err := os.ReadFile(filepath.Join(primaryDirectory, generated.CertificateFile))
	if err != nil {
		t.Fatal(err)
	}
	certificateBlock, _ := pem.Decode(certificatePEM)
	if certificateBlock == nil {
		t.Fatal("generated node certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	trustedClient, err := httpClientWithClusterTrust(nil, trustAnchor)
	if err != nil {
		t.Fatal(err)
	}
	transport := trustedClient.Transport.(*http.Transport)
	// The generated anchor holds the classical CA and the ML-DSA one.
	//lint:ignore SA1019 the pool holds only the cluster CAs, never SystemCertPool's.
	if subjects := transport.TLSClientConfig.RootCAs.Subjects(); len(subjects) != 2 {
		t.Fatalf("cluster trust pool contains %d roots, want the pinned cluster CAs only", len(subjects))
	}
	if !slices.Contains(transport.TLSClientConfig.NextProtos, certificates.PQPeerProtocol) {
		t.Fatalf("a client trusting an ML-DSA CA does not ask for the ML-DSA certificate: %v", transport.TLSClientConfig.NextProtos)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "127.0.0.1", Roots: transport.TLSClientConfig.RootCAs}); err != nil {
		t.Fatalf("bundled CA does not trust the leader certificate: %v", err)
	}
	privateKeyPEM, err := os.ReadFile(filepath.Join(primaryDirectory, generated.PrivateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	keyPair, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	serverConnection, clientConnection := net.Pipe()
	defer serverConnection.Close()
	defer clientConnection.Close()
	serverTLS := tls.Server(serverConnection, &tls.Config{Certificates: []tls.Certificate{keyPair}, MinVersion: tls.VersionTLS13})
	clientConfiguration := transport.TLSClientConfig.Clone()
	clientConfiguration.ServerName = "127.0.0.1"
	clientTLS := tls.Client(clientConnection, clientConfiguration)
	serverHandshake := make(chan error, 1)
	go func() { serverHandshake <- serverTLS.Handshake() }()
	if err := clientTLS.Handshake(); err != nil {
		t.Fatalf("client handshake with bundled cluster CA: %v", err)
	}
	if err := <-serverHandshake; err != nil {
		t.Fatalf("server handshake with bundled cluster CA: %v", err)
	}

	replicaDirectory := t.TempDir()
	trustPath, err := writeClusterTrustAnchor(replicaDirectory, trustAnchor)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(trustPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("persisted trust anchor: info=%v error=%v", info, err)
	}

	reopened, err := Open(Options{DataDirectory: replicaDirectory, NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	reopenedTransport := reopened.httpClient.Transport.(*http.Transport)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "127.0.0.1", Roots: reopenedTransport.TLSClientConfig.RootCAs}); err != nil {
		t.Fatalf("persisted cluster trust was not loaded: %v", err)
	}

	replicaCertificateManager := certificates.New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), replicaDirectory)
	replicaCertificate, err := replicaCertificateManager.GenerateClusterPKI(context.Background(), certificates.ClusterPKIOptions{
		NodeName: "dns-2", Names: []string{"dns-2.example"}, StorageDirectory: "replica-pki", ValidFor: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	withLocalIdentity, err := Open(Options{
		DataDirectory: replicaDirectory, NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		TrustAnchorFile: filepath.Join(replicaDirectory, replicaCertificate.CAFile),
	})
	if err != nil {
		t.Fatal(err)
	}
	identityTransport := withLocalIdentity.httpClient.Transport.(*http.Transport)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "127.0.0.1", Roots: identityTransport.TLSClientConfig.RootCAs}); err != nil {
		t.Fatalf("local node identity displaced persisted primary trust: %v", err)
	}
}

func TestReplicaJoinSyncAndManualPromotion(t *testing.T) {
	primary, err := Open(Options{DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replicaClient := &http.Client{Transport: serviceRoundTripper{primary: primary}}
	replica, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380", HTTPClient: replicaClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Join(context.Background(), JoinOptions{PrimaryURL: "https://dns-1.example:5380", Token: token.Token, Addresses: []string{"192.0.2.2"}}); err != nil {
		t.Fatal(err)
	}
	if state := replica.Snapshot(); state.LocalRole != RoleReplica || state.Generation != 2 || state.PrimaryID != primary.nodeID || state.Synchronized != 0 || state.Nodes[1].SyncState != "unverified" {
		t.Fatalf("unverified replica state = %#v", state)
	}
	if state := primary.Snapshot(); len(state.Nodes) != 2 || state.Nodes[0].ID != primary.nodeID || state.Nodes[0].Role != RolePrimary {
		t.Fatalf("primary is not first in cluster nodes: %#v", state.Nodes)
	}
	primary.StartMonitoring(context.Background())
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state := replica.Snapshot(); state.Synchronized != 2 || state.Nodes[0].SyncState != SyncCurrent || state.Nodes[1].SyncState != SyncCurrent {
		t.Fatalf("verified replica state = %#v", state)
	}
	state := primary.Snapshot()
	index := slices.IndexFunc(state.Nodes, func(node Node) bool { return node.ID == replica.nodeID })
	if index < 0 || state.Nodes[index].State != StateOnline || state.Nodes[index].SyncState != SyncCurrent {
		t.Fatalf("primary telemetry = %#v", state)
	}
	if err := replica.Promote(context.Background(), replica.nodeID); err != nil {
		t.Fatal(err)
	}
	if state := replica.Snapshot(); state.LocalRole != RolePrimary || state.PrimaryID != replica.nodeID || state.Generation != 3 {
		t.Fatalf("promoted state = %#v", state)
	}
}

func TestPrimaryHandsOffToReplicaOnNextSynchronization(t *testing.T) {
	primary, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replicaDirectory := t.TempDir()
	replica, err := Open(Options{
		DataDirectory: replicaDirectory, NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		HTTPClient: &http.Client{Transport: serviceRoundTripper{primary: primary}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Join(context.Background(), JoinOptions{
		PrimaryURL: "https://dns-1.example:5380", Token: token.Token, Addresses: []string{"192.0.2.2"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatalf("initial replica synchronization: %v", err)
	}
	if err := primary.Promote(context.Background(), replica.nodeID); err != nil {
		t.Fatalf("planned primary handoff: %v", err)
	}
	if state := primary.Snapshot(); state.PrimaryID != replica.nodeID || state.LocalRole != RoleReplica {
		t.Fatalf("former primary state after handoff = %#v", state)
	}
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatalf("replica converge planned handoff: %v", err)
	}
	if state := replica.Snapshot(); state.PrimaryID != replica.nodeID || state.LocalRole != RolePrimary || state.Generation != 3 {
		t.Fatalf("promoted replica state = %#v", state)
	}
	primary.baseHTTPClient = &http.Client{Transport: serviceRoundTripper{primary: replica}}
	if err := primary.syncFromPrimary(context.Background()); err != nil {
		t.Fatalf("former primary synchronize from promoted replica: %v", err)
	}
	if state := primary.Snapshot(); state.PrimaryID != replica.nodeID || state.LocalRole != RoleReplica || state.Generation != 3 {
		t.Fatalf("former primary after reverse synchronization = %#v", state)
	}
	if err := primary.Promote(context.Background(), "00000000-0000-4000-8000-000000000000"); err == nil {
		t.Fatal("replica promoted a different, unknown node")
	}
}

func TestReplicaSynchronizationEndpointDoesNotCreateMembershipGeneration(t *testing.T) {
	primary, replica := joinedClusterServices(t)
	before := replica.Snapshot()
	heartbeat := Heartbeat{
		NodeID: primary.nodeID, Name: "changed-primary", AdvertiseURL: "https://changed-primary.example:5380",
		Version: "changed", Addresses: []string{"192.0.2.99"}, AppliedGeneration: before.Generation,
		StateDigest: replica.manifest.StateDigest, UpSince: time.Now(), SentAt: time.Now(),
	}
	if _, err := replica.SynchronizeWithProof(context.Background(), heartbeat, signedProof(primary, replica.manifest.StatusKey, heartbeat)); err != nil {
		t.Fatal(err)
	}
	after := replica.Snapshot()
	if after.Generation != before.Generation || after.PrimaryID != before.PrimaryID {
		t.Fatalf("replica synchronization endpoint changed membership: before=%#v after=%#v", before, after)
	}
}

func TestReplicaAcceptsEqualGenerationHandoffFromTrustedPrimary(t *testing.T) {
	primary, replica := joinedClusterServices(t)
	if err := primary.Promote(context.Background(), replica.nodeID); err != nil {
		t.Fatal(err)
	}

	replica.mu.Lock()
	conflicting := cloneManifest(replica.manifest)
	conflicting.Generation = primary.manifest.Generation
	conflicting.UpdatedAt = time.Now()
	replica.manifest = conflicting
	replica.mu.Unlock()

	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	state := replica.Snapshot()
	if state.LocalRole != RolePrimary || state.PrimaryID != replica.nodeID || state.Generation != primary.manifest.Generation {
		t.Fatalf("equal-generation handoff was not applied: %#v", state)
	}
}

func joinedClusterServices(t *testing.T) (*Service, *Service) {
	t.Helper()
	primary, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		HTTPClient: &http.Client{Transport: serviceRoundTripper{primary: primary}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Join(context.Background(), JoinOptions{
		PrimaryURL: "https://dns-1.example:5380", Token: token.Token, Addresses: []string{"192.0.2.2"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	return primary, replica
}

func TestPlannedHandoffTrustsPromotedReplicasPrivateCA(t *testing.T) {
	primary, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	replicaDirectory := t.TempDir()
	manager := certificates.New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), replicaDirectory)
	generated, err := manager.GenerateClusterPKI(context.Background(), certificates.ClusterPKIOptions{
		NodeName: "dns-2", Names: []string{"dns-2.example"}, StorageDirectory: "pki", ValidFor: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	replicaCA, err := os.ReadFile(filepath.Join(replicaDirectory, generated.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replicaID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := primary.Enroll(context.Background(), JoinRequest{
		Token: token.Token, NodeID: replicaID, Name: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		TrustAnchor: string(replicaCA), Addresses: []string{"192.0.2.2"},
	}); err != nil {
		t.Fatal(err)
	}
	primary.telemetry[replicaID] = nodeTelemetry{
		heartbeat: Heartbeat{NodeID: replicaID, AppliedGeneration: primary.manifest.Generation, StateDigest: primary.manifest.StateDigest},
		received:  primary.clock(),
	}
	if err := primary.Promote(context.Background(), replicaID); err != nil {
		t.Fatal(err)
	}
	promoted, found := manifestMember(primary.manifest, replicaID)
	if !found {
		t.Fatal("promoted replica missing from manifest")
	}
	tlsConfiguration, err := primary.TLSConfigForNode(promoted.ID)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM, err := os.ReadFile(filepath.Join(replicaDirectory, generated.CertificateFile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certificatePEM)
	if block == nil {
		t.Fatal("replica certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfiguration == nil {
		t.Fatal("promoted replica TLS configuration is nil")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "dns-2.example", Roots: tlsConfiguration.RootCAs}); err != nil {
		t.Fatalf("former primary does not trust promoted replica: %v", err)
	}
}

func TestClusterNodesOrderPrimaryThenReplicasByName(t *testing.T) {
	nodes := []Node{
		{ID: "replica-z", Name: "Zulu", Role: RoleReplica},
		{ID: "replica-a", Name: "alpha", Role: RoleReplica},
		{ID: "primary", Name: "middle", Role: RolePrimary},
	}
	sortClusterNodes(nodes, "primary")
	want := []string{"primary", "replica-a", "replica-z"}
	for index, node := range nodes {
		if node.ID != want[index] {
			t.Fatalf("node %d = %q, want %q (all nodes: %#v)", index, node.ID, want[index], nodes)
		}
	}
}

func TestPrimaryRemovesReplicaMembership(t *testing.T) {
	primary, err := Open(Options{DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replicaDirectory := t.TempDir()
	replica, err := Open(Options{
		DataDirectory: replicaDirectory, NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		HTTPClient: &http.Client{Transport: serviceRoundTripper{primary: primary}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Join(context.Background(), JoinOptions{
		PrimaryURL: "https://dns-1.example:5380", Token: token.Token, Addresses: []string{"192.0.2.2"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := primary.Remove(context.Background(), replica.nodeID); err != nil {
		t.Fatal(err)
	}
	state := primary.Snapshot()
	if len(state.Nodes) != 1 || state.Nodes[0].ID != primary.nodeID {
		t.Fatalf("cluster nodes after removal = %#v", state.Nodes)
	}
	if state.Generation != 3 {
		t.Fatalf("cluster generation after removal = %d, want 3", state.Generation)
	}
	replicaNodeID := replica.nodeID
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatalf("replica apply membership removal: %v", err)
	}
	if state := replica.Snapshot(); state.Initialized || state.NodeID != replicaNodeID || len(state.Nodes) != 0 {
		t.Fatalf("removed replica retained cluster membership: %#v", state)
	}
	if _, err := os.Stat(filepath.Join(replicaDirectory, manifestFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("removed replica manifest still exists: %v", err)
	}
	if err := primary.Delete(context.Background()); err != nil {
		t.Fatalf("delete single-node cluster after removal: %v", err)
	}
}

func TestReplicaLeavesClusterAndPreservesLocalIdentityAndDNSState(t *testing.T) {
	primaryState := &memoryStateReplicator{contents: []byte(`{"zones":["example.test"]}`)}
	primary, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380",
		Replicator: primaryState,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if err := primary.Leave(context.Background()); err == nil || !strings.Contains(err.Error(), "primary cannot leave") {
		t.Fatalf("primary leave error = %v", err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replicaDirectory := t.TempDir()
	replicaState := &memoryStateReplicator{}
	replica, err := Open(Options{
		DataDirectory: replicaDirectory, NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		HTTPClient: &http.Client{Transport: serviceRoundTripper{primary: primary}}, Replicator: replicaState,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Join(context.Background(), JoinOptions{
		PrimaryURL: "https://dns-1.example:5380", Token: token.Token, Addresses: []string{"192.0.2.2"},
	}); err != nil {
		t.Fatal(err)
	}
	replicaNodeID := replica.nodeID
	if err := replica.Leave(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state := replica.Snapshot(); state.Initialized || state.NodeID != replicaNodeID || len(state.Nodes) != 0 {
		t.Fatalf("replica retained cluster membership after leave: %#v", state)
	}
	if got := string(replicaState.current()); got != `{"zones":["example.test"]}` {
		t.Fatalf("replicated DNS state after leave = %s", got)
	}
	if len(primary.Snapshot().Nodes) != 2 {
		t.Fatalf("local leave unexpectedly changed primary membership: %#v", primary.Snapshot().Nodes)
	}
	if _, err := os.Stat(filepath.Join(replicaDirectory, manifestFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replica manifest still exists after leave: %v", err)
	}
	reopened, err := Open(Options{DataDirectory: replicaDirectory, NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	if state := reopened.Snapshot(); state.Initialized || state.NodeID != replicaNodeID {
		t.Fatalf("reopened replica state after leave = %#v", state)
	}
}

func TestPrimaryDeletesClusterAndReleasesEnrolledReplica(t *testing.T) {
	primaryDirectory := t.TempDir()
	primary, err := Open(Options{DataDirectory: primaryDirectory, NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		HTTPClient: &http.Client{Transport: serviceRoundTripper{primary: primary}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Join(context.Background(), JoinOptions{
		PrimaryURL: "https://dns-1.example:5380", Token: token.Token, Addresses: []string{"192.0.2.2"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := primary.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}
	if state := primary.Snapshot(); state.Initialized {
		t.Fatalf("deleted primary retained cluster state: %#v", state)
	}
	if _, err := os.Stat(filepath.Join(primaryDirectory, revocationsFileName)); err != nil {
		t.Fatalf("destroyed cluster record was not persisted: %v", err)
	}
	if err := primary.Initialize(context.Background(), "replacement.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatalf("release replica after cluster deletion: %v", err)
	}
	if state := replica.Snapshot(); state.Initialized {
		t.Fatalf("replica retained membership after cluster deletion: %#v", state)
	}
	reopened, err := Open(Options{DataDirectory: primaryDirectory, NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.revocations) != 1 {
		t.Fatalf("persisted destroyed cluster records = %#v", reopened.revocations)
	}
}

func TestNodeIdentityChangesSynchronizeAfterRestart(t *testing.T) {
	primary, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380", Version: "1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380", Version: "1.0.0",
		HTTPClient: &http.Client{Transport: serviceRoundTripper{primary: primary}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Join(context.Background(), JoinOptions{
		PrimaryURL: "https://dns-1.example:5380", Token: token.Token, Addresses: []string{"192.0.2.2"},
	}); err != nil {
		t.Fatal(err)
	}
	replica.mu.Lock()
	replica.nodeName = "edge-dns"
	replica.configuredName = "edge-dns"
	replica.advertiseURL = "https://edge-dns.example:5443"
	replica.version = "1.1.0"
	replica.mu.Unlock()
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	primaryState := primary.Snapshot()
	updatedReplica := primaryState.Nodes[1]
	if updatedReplica.ID != replica.nodeID || updatedReplica.Name != "edge-dns" || updatedReplica.AdvertiseURL != "https://edge-dns.example:5443" || updatedReplica.Version != "1.1.0" {
		t.Fatalf("primary replica identity after synchronization = %#v", updatedReplica)
	}
	if replica.Snapshot().Generation != primaryState.Generation {
		t.Fatalf("replica generation = %d, primary generation = %d", replica.Snapshot().Generation, primaryState.Generation)
	}

	primary.mu.Lock()
	primary.nodeName = "core-dns"
	primary.configuredName = "core-dns"
	primary.advertiseURL = "https://core-dns.example:5443"
	primary.version = "1.2.0"
	primary.mu.Unlock()
	if err := primary.refreshPrimaryState(context.Background()); err != nil {
		t.Fatal(err)
	}
	local := primary.Snapshot().Nodes[0]
	if local.ID != primary.nodeID || local.Name != "core-dns" || local.AdvertiseURL != "https://core-dns.example:5443" || local.Version != "1.2.0" {
		t.Fatalf("primary identity after restart reconciliation = %#v", local)
	}
}

func TestReplicaAppliesStateAtEnrollmentAndOnSynchronization(t *testing.T) {
	var primaryLogs bytes.Buffer
	var replicaLogs bytes.Buffer
	primaryState := &memoryStateReplicator{contents: []byte(`{"zones":["example.test"]}`)}
	primary, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380",
		Replicator: primaryState, Logger: slog.New(slog.NewTextHandler(&primaryLogs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	replicaState := &memoryStateReplicator{}
	replica, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		HTTPClient: &http.Client{Transport: serviceRoundTripper{primary: primary}}, Replicator: replicaState,
		Logger: slog.New(slog.NewTextHandler(&replicaLogs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Join(context.Background(), JoinOptions{
		PrimaryURL: "https://dns-1.example:5380", Token: token.Token, Addresses: []string{"192.0.2.2"},
	}); err != nil {
		t.Fatal(err)
	}
	if got := string(replicaState.current()); got != `{"zones":["example.test"]}` {
		t.Fatalf("enrolled replica state = %q", got)
	}
	if replica.Snapshot().Generation != 2 {
		t.Fatalf("enrolled generation = %d", replica.Snapshot().Generation)
	}

	primaryState.replace([]byte(`{"zones":["example.test","internal.test"]}`))
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := string(replicaState.current()); got != `{"zones":["example.test","internal.test"]}` {
		t.Fatalf("synchronized replica state = %q", got)
	}
	if replica.Snapshot().Generation != 3 {
		t.Fatalf("synchronized generation = %d", replica.Snapshot().Generation)
	}
	if logs := replicaLogs.String(); !strings.Contains(logs, `msg="cluster synchronization applied"`) || !strings.Contains(logs, "from_generation=2") || !strings.Contains(logs, "generation=3") || !strings.Contains(logs, "state_updated=true") {
		t.Fatalf("replica synchronization logs = %q", logs)
	}
	if logs := primaryLogs.String(); !strings.Contains(logs, `msg="cluster replica synchronization observed"`) || !strings.Contains(logs, "applied_generation=2") || !strings.Contains(logs, "current_generation=3") {
		t.Fatalf("primary synchronization logs = %q", logs)
	}
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	primaryAfterConvergence := primaryLogs.String()
	replicaAfterConvergence := replicaLogs.String()
	if !strings.Contains(primaryAfterConvergence, "applied_generation=3") || !strings.Contains(primaryAfterConvergence, "sync_state=current") {
		t.Fatalf("primary convergence logs = %q", primaryAfterConvergence)
	}
	if err := replica.syncFromPrimary(context.Background()); err != nil {
		t.Fatal(err)
	}
	if logs := primaryLogs.String(); logs != primaryAfterConvergence {
		t.Fatalf("unchanged heartbeat produced a primary log: before=%q after=%q", primaryAfterConvergence, logs)
	}
	if logs := replicaLogs.String(); logs != replicaAfterConvergence {
		t.Fatalf("unchanged synchronization produced a replica log: before=%q after=%q", replicaAfterConvergence, logs)
	}
	info, err := os.Stat(stateSnapshotPath(replica.directory, replica.manifest.StateDigest))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("replica snapshot permissions: info=%v error=%v", info, err)
	}
}

func TestReplicaCanRetryEnrollmentAfterLocalStateApplyFailure(t *testing.T) {
	primaryState := &memoryStateReplicator{contents: []byte(`{"zones":["example.test"]}`)}
	primary, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example:5380",
		Replicator: primaryState,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	replicaState := &failOnceStateReplicator{failures: 1}
	replica, err := Open(Options{
		DataDirectory: t.TempDir(), NodeName: "dns-2", AdvertiseURL: "https://dns-2.example:5380",
		HTTPClient: &http.Client{Transport: serviceRoundTripper{primary: primary}}, Replicator: replicaState,
	})
	if err != nil {
		t.Fatal(err)
	}
	token, err := primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	options := JoinOptions{PrimaryURL: "https://dns-1.example:5380", Token: token.Token, Addresses: []string{"192.0.2.2"}}
	if err := replica.Join(context.Background(), options); err == nil {
		t.Fatal("first enrollment unexpectedly succeeded")
	}

	token, err = primary.CreateEnrollmentToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	options.Token = token.Token
	if err := replica.Join(context.Background(), options); err != nil {
		t.Fatalf("retry enrollment: %v", err)
	}
	if got := string(replicaState.current()); got != `{"zones":["example.test"]}` {
		t.Fatalf("replica state after retry = %q", got)
	}
	if state := primary.Snapshot(); len(state.Nodes) != 2 {
		t.Fatalf("primary nodes after retry = %d, want 2", len(state.Nodes))
	}
}

func TestDeletePreservesStableNodeIdentity(t *testing.T) {
	directory := t.TempDir()
	service, err := Open(Options{DataDirectory: directory, AdvertiseURL: "https://dns-1.example:5380"})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := service.nodeID
	if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if err := service.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(Options{DataDirectory: directory})
	if err != nil {
		t.Fatal(err)
	}
	if reopened.nodeID != nodeID || reopened.Snapshot().Initialized {
		t.Fatalf("delete changed stable identity: %#v", reopened.Snapshot())
	}
}

type serviceRoundTripper struct{ primary *Service }

type memoryStateReplicator struct {
	mu       sync.Mutex
	contents []byte
}

type controlledStateReplicator struct {
	memoryStateReplicator
	captureCalls   atomic.Int32
	captureStarted chan struct{}
	captureRelease chan struct{}
	failCapture    atomic.Bool
	startOnce      sync.Once
}

type observedWaitContext struct {
	context.Context
	observed chan struct{}
	once     sync.Once
}

func (ctx *observedWaitContext) Done() <-chan struct{} {
	ctx.once.Do(func() { close(ctx.observed) })
	return nil
}

func (replicator *controlledStateReplicator) Capture(ctx context.Context) ([]byte, error) {
	replicator.captureCalls.Add(1)
	if replicator.captureStarted != nil {
		replicator.startOnce.Do(func() { close(replicator.captureStarted) })
	}
	if replicator.captureRelease != nil {
		select {
		case <-replicator.captureRelease:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if replicator.failCapture.CompareAndSwap(true, false) {
		return nil, errors.New("simulated state capture failure")
	}
	return replicator.current(), nil
}

type failOnceStateReplicator struct {
	memoryStateReplicator
	failures int
}

func (replicator *failOnceStateReplicator) Apply(_ context.Context, contents []byte) error {
	if replicator.failures > 0 {
		replicator.failures--
		return errors.New("simulated local state apply failure")
	}
	replicator.replace(contents)
	return nil
}

func (replicator *memoryStateReplicator) Capture(context.Context) ([]byte, error) {
	return replicator.current(), nil
}

func (replicator *memoryStateReplicator) Apply(_ context.Context, contents []byte) error {
	replicator.replace(contents)
	return nil
}

func (replicator *memoryStateReplicator) current() []byte {
	replicator.mu.Lock()
	defer replicator.mu.Unlock()
	return append([]byte(nil), replicator.contents...)
}

func (replicator *memoryStateReplicator) replace(contents []byte) {
	replicator.mu.Lock()
	defer replicator.mu.Unlock()
	replicator.contents = append([]byte(nil), contents...)
}

func (roundTripper serviceRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	status := http.StatusOK
	var body any
	switch request.URL.Path {
	case enrollmentPath:
		var input JoinRequest
		if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
			return nil, err
		}
		input.ReadSigningKeys(request.Header)
		configuration, err := roundTripper.primary.Enroll(request.Context(), input)
		body = configuration
		status = http.StatusCreated
		if err != nil {
			body = map[string]string{"error": err.Error()}
			status = http.StatusUnprocessableEntity
		}
	case syncPath:
		var heartbeat Heartbeat
		if err := json.NewDecoder(request.Body).Decode(&heartbeat); err != nil {
			return nil, err
		}
		configuration, err := roundTripper.primary.SynchronizeWithProof(request.Context(), heartbeat, HeartbeatProofFrom(request.Header))
		body = configuration
		if err != nil {
			body = map[string]string{"error": err.Error()}
			if errors.Is(err, ErrNodeRemoved) {
				status = http.StatusGone
			} else {
				status = http.StatusUnprocessableEntity
			}
		}
	default:
		status = http.StatusNotFound
		body = map[string]string{"error": "not found"}
	}
	contents, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: status, Status: http.StatusText(status), Header: make(http.Header),
		Body: io.NopCloser(bytes.NewReader(contents)), Request: request,
	}, nil
}

func TestRefreshPrimaryStateDiscardsCaptureAfterStateReplacement(t *testing.T) {
	for _, replaceCluster := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster-replaced-%t", replaceCluster), func(t *testing.T) {
			replicator := &controlledStateReplicator{}
			replicator.replace([]byte(`{"state":"initial"}`))
			service, err := Open(Options{DataDirectory: t.TempDir(), Replicator: replicator})
			if err != nil {
				t.Fatal(err)
			}
			if err := service.Initialize(context.Background(), "cluster.example", []string{"192.0.2.1"}); err != nil {
				t.Fatal(err)
			}
			replicator.replace([]byte(`{"state":"captured"}`))
			replicator.captureStarted = make(chan struct{})
			replicator.captureRelease = make(chan struct{})
			done := make(chan error, 1)
			go func() { done <- service.refreshPrimaryState(context.Background()) }()
			<-replicator.captureStarted
			service.mu.Lock()
			service.manifest.Generation++
			if replaceCluster {
				service.manifest.ClusterID = "replacement-cluster"
			} else {
				service.manifest.StateDigest = stateDigest([]byte(`{"state":"applied"}`))
			}
			expectedID, expectedDigest, expectedGeneration := service.manifest.ClusterID, service.manifest.StateDigest, service.manifest.Generation
			service.mu.Unlock()
			close(replicator.captureRelease)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			service.mu.RLock()
			defer service.mu.RUnlock()
			if service.manifest.ClusterID != expectedID || service.manifest.StateDigest != expectedDigest || service.manifest.Generation != expectedGeneration {
				t.Fatalf("stale capture overwrote replacement: %+v", service.manifest)
			}
		})
	}
}

// A node whose pinned anchor has only a classical CA, such as one enrolled
// before ML-DSA certificates or one that hasn't heard of the upgrade yet,
// doesn't ask for the ML-DSA certificate, so it keeps verifying the one its
// anchor covers.
func TestClassicalAnchorDoesNotAskForMLDSA(t *testing.T) {
	directory := t.TempDir()
	generated, err := certificates.New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), directory).GenerateClusterPKI(context.Background(), certificates.ClusterPKIOptions{
		NodeName: "dns-1", Names: []string{"127.0.0.1"}, ValidFor: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := os.ReadFile(filepath.Join(directory, generated.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	classical, _ := pem.Decode(anchor)
	client, err := httpClientWithClusterTrust(nil, pem.EncodeToMemory(classical))
	if err != nil {
		t.Fatal(err)
	}
	if protocols := client.Transport.(*http.Transport).TLSClientConfig.NextProtos; slices.Contains(protocols, certificates.PQPeerProtocol) {
		t.Fatalf("a classical-only anchor asked for ML-DSA: %v", protocols)
	}
}
