package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drudge/sable/internal/config"
	"github.com/pelletier/go-toml/v2"
)

// countingConfigurationManager is a replica's configuration manager that
// counts how often a snapshot actually rewrote its configuration.
func countingConfigurationManager(t *testing.T) (*config.Manager, *int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sable.toml")
	encoded, err := toml.Marshal(config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	applies := 0
	manager := config.NewManager(path, config.Defaults(), func(context.Context, config.Config, config.Config) error {
		applies++
		return nil
	})
	return manager, &applies
}

func captureClusterState(t *testing.T, source config.Config) []byte {
	t.Helper()
	ctx := context.Background()
	manager := newTestConfigurationManager(t, source)
	if err := manager.Update(ctx, func(*config.Config) error { return nil }); err != nil {
		t.Fatal(err)
	}
	contents, err := newClusterStateReplicator(manager, newTestZoneManager(t, nil), nil, newTestTSIGStore(), newTestUniFiCredentials(), newTestOIDCSecrets()).Capture(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return contents
}

// Devices replicate from the primary: a device added there reaches the
// replica, and an unchanged list does not rewrite the replica's file again.
func TestClusterStateReplicatesDevices(t *testing.T) {
	ctx := context.Background()
	source := config.Defaults()
	source.Clients = []config.Client{{Name: "Living Room TV", MAC: "aa:bb:cc:dd:ee:01"}}
	contents := captureClusterState(t, source)

	_, runtimeConfiguration, err := decodeClusterState(contents)
	if err != nil {
		t.Fatal(err)
	}
	if runtimeConfiguration.Devices == nil {
		t.Fatal("primary's snapshot carries no devices")
	}

	target, applies := countingConfigurationManager(t)
	replicator := newClusterStateReplicator(target, newTestZoneManager(t, nil), nil, newTestTSIGStore(), newTestUniFiCredentials(), newTestOIDCSecrets())
	for range 3 {
		if err := replicator.Apply(ctx, contents); err != nil {
			t.Fatal(err)
		}
	}
	clients := target.Current().Config.Clients
	if len(clients) != 1 || clients[0].Name != "Living Room TV" {
		t.Fatalf("replica devices = %#v", clients)
	}
	if *applies != 1 {
		t.Fatalf("unchanged devices rewrote configuration %d times, want 1", *applies)
	}

	// A primary whose last device was removed must clear the replica's list too.
	empty := captureClusterState(t, config.Defaults())
	if err := replicator.Apply(ctx, empty); err != nil {
		t.Fatal(err)
	}
	if clients := target.Current().Config.Clients; len(clients) != 0 {
		t.Fatalf("removed device stayed on the replica: %#v", clients)
	}
}

// An older primary that sends no MCP section leaves the replica's own setting
// alone, and must not look like a change on every heartbeat.
func TestClusterStateIsIdleWhenPrimaryOmitsMCP(t *testing.T) {
	ctx := context.Background()
	contents := captureClusterState(t, config.Defaults())
	var snapshot clusterStateSnapshot
	if err := json.Unmarshal(contents, &snapshot); err != nil {
		t.Fatal(err)
	}
	var runtimeConfiguration clusterRuntimeConfiguration
	if err := toml.Unmarshal(snapshot.Configuration, &runtimeConfiguration); err != nil {
		t.Fatal(err)
	}
	runtimeConfiguration.MCP = nil
	var err error
	if snapshot.Configuration, err = toml.Marshal(runtimeConfiguration); err != nil {
		t.Fatal(err)
	}
	if contents, err = json.Marshal(snapshot); err != nil {
		t.Fatal(err)
	}

	target, applies := countingConfigurationManager(t)
	if err := target.Update(ctx, func(candidate *config.Config) error {
		candidate.MCP.Enabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	*applies = 0
	replicator := newClusterStateReplicator(target, newTestZoneManager(t, nil), nil, newTestTSIGStore(), newTestUniFiCredentials(), newTestOIDCSecrets())
	for range 3 {
		if err := replicator.Apply(ctx, contents); err != nil {
			t.Fatal(err)
		}
	}
	if !target.Current().Config.MCP.Enabled {
		t.Fatal("missing MCP section turned the replica's endpoint off")
	}
	if *applies > 1 {
		t.Fatalf("snapshot without MCP rewrote configuration %d times, want at most 1", *applies)
	}
}

// Passkeys are read live, so toggling them is not a restart-only change.
// Every other security field still is.
func TestSecurityComparisonIgnoresOnlyThePasskeySwitch(t *testing.T) {
	active := config.Defaults().Security
	candidate := active
	candidate.PasskeysDisabled = !active.PasskeysDisabled
	if !securityMatchesIgnoringPasskeys(active, candidate) {
		t.Fatal("passkey toggle was treated as a restart-only change")
	}
	candidate.SessionTTL = config.Duration{Duration: active.SessionTTL.Duration + time.Hour}
	if securityMatchesIgnoringPasskeys(active, candidate) {
		t.Fatal("session TTL change no longer requires a restart")
	}
}
