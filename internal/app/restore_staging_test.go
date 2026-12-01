package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/drudge/sable/internal/backup"
	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/store"
)

func TestStageRestoreDefersEveryMutationUntilStartup(t *testing.T) {
	ctx := context.Background()
	sourcePath := newBackupDeployment(t)
	sealed, err := CreateBackup(ctx, BackupOptions{ConfigurationPath: sourcePath, Passphrase: backupTestPassphrase})
	if err != nil {
		t.Fatalf("CreateBackup() error = %v", err)
	}
	sealed = backupWithZoneName(t, sealed, "restored.test")
	targetPath := newBackupDeployment(t)

	result, err := StageRestore(ctx, RestoreOptions{
		ConfigurationPath: targetPath,
		Contents:          sealed,
		Passphrase:        backupTestPassphrase,
		KeepConfiguration: true,
	})
	if err != nil {
		t.Fatalf("StageRestore() error = %v", err)
	}
	if result.Zones != 1 {
		t.Fatalf("StageRestore() result = %+v", result)
	}
	assertOnlyZone(t, targetPath, "example.test")
	if _, err := os.Stat(targetPath + pendingRestoreMarkerSuffix); err != nil {
		t.Fatalf("pending marker: %v", err)
	}

	applied, err := applyStagedRestore(ctx, targetPath)
	if err != nil {
		t.Fatalf("applyStagedRestore() error = %v", err)
	}
	if !applied {
		t.Fatal("applyStagedRestore() did not find the staged archive")
	}
	assertOnlyZone(t, targetPath, "restored.test")
	for _, suffix := range []string{pendingRestoreMarkerSuffix, applyingRestoreMarkerSuffix, pendingRestoreArchiveSuffix, rollbackKeySuffix, rollbackArchiveSuffix} {
		if _, err := os.Stat(targetPath + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("restore artifact %s remains: %v", suffix, err)
		}
	}
}

func TestStageRestoreRejectsReplacementUntilThePendingRestoreIsApplied(t *testing.T) {
	ctx := context.Background()
	sourcePath := newBackupDeployment(t)
	sealed, err := CreateBackup(ctx, BackupOptions{ConfigurationPath: sourcePath, Passphrase: backupTestPassphrase})
	if err != nil {
		t.Fatalf("CreateBackup() error = %v", err)
	}
	targetPath := newBackupDeployment(t)
	options := RestoreOptions{
		ConfigurationPath: targetPath,
		Contents:          sealed,
		Passphrase:        backupTestPassphrase,
		KeepConfiguration: true,
	}
	if _, err := StageRestore(ctx, options); err != nil {
		t.Fatalf("first StageRestore() error = %v", err)
	}
	if _, err := StageRestore(ctx, options); err == nil {
		t.Fatal("second StageRestore() replaced the pending restore")
	}
}

func TestApplyStagedRestoreResumesAnAlreadyClaimedRestore(t *testing.T) {
	ctx := context.Background()
	sourcePath := newBackupDeployment(t)
	sealed, err := CreateBackup(ctx, BackupOptions{ConfigurationPath: sourcePath, Passphrase: backupTestPassphrase})
	if err != nil {
		t.Fatalf("CreateBackup() error = %v", err)
	}
	sealed = backupWithZoneName(t, sealed, "resumed.test")
	targetPath := newBackupDeployment(t)
	if _, err := StageRestore(ctx, RestoreOptions{
		ConfigurationPath: targetPath,
		Contents:          sealed,
		Passphrase:        backupTestPassphrase,
		KeepConfiguration: true,
	}); err != nil {
		t.Fatalf("StageRestore() error = %v", err)
	}
	if err := os.Rename(targetPath+pendingRestoreMarkerSuffix, targetPath+applyingRestoreMarkerSuffix); err != nil {
		t.Fatal(err)
	}
	if applied, err := applyStagedRestore(ctx, targetPath); err != nil || !applied {
		t.Fatalf("applyStagedRestore() = %t, %v", applied, err)
	}
	assertOnlyZone(t, targetPath, "resumed.test")
}

func TestRestoreRollsBackSectionsAppliedBeforeALateFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	sourcePath := newBackupDeployment(t)
	sealed, err := CreateBackup(ctx, BackupOptions{ConfigurationPath: sourcePath, Passphrase: backupTestPassphrase})
	if err != nil {
		t.Fatalf("CreateBackup() error = %v", err)
	}
	sealed = backupWithZoneName(t, sealed, "restored.test")
	targetPath := newBackupDeployment(t)
	originalConfiguration, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatal(err)
	}

	_, err = RestoreBackup(ctx, RestoreOptions{
		ConfigurationPath: targetPath,
		Contents:          sealed,
		Passphrase:        backupTestPassphrase,
		KeepConfiguration: true,
		Progress: func(progress backup.Progress) {
			if progress.Stage == "Restoring users, roles, and tokens" {
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RestoreBackup() error = %v, want context cancellation", err)
	}
	assertOnlyZone(t, targetPath, "example.test")
	restoredConfiguration, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredConfiguration) != string(originalConfiguration) {
		t.Fatal("failed restore did not put the original configuration back")
	}
	if _, err := os.Stat(targetPath + rollbackKeySuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback marker remains: %v", err)
	}
}

func backupWithZoneName(t *testing.T, sealed []byte, name string) []byte {
	t.Helper()
	archive, err := backup.Decode(sealed, backupTestPassphrase)
	if err != nil {
		t.Fatalf("backup.Decode() error = %v", err)
	}
	archive.Zones[0].ID = "restored-zone"
	archive.Zones[0].Name = name
	for index := range archive.Zones[0].Records {
		archive.Zones[0].Records[index].Name = name
	}
	sealed, err = backup.Encode(archive, backupTestPassphrase)
	if err != nil {
		t.Fatalf("backup.Encode() error = %v", err)
	}
	return sealed
}

func assertOnlyZone(t *testing.T, configurationPath, name string) {
	t.Helper()
	configuration, err := config.Load(configurationPath)
	if err != nil {
		t.Fatalf("config.Load() error = %v", err)
	}
	database, err := store.Open(context.Background(), configuration.Database.Driver, configuration.Database.DSN)
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer database.Close()
	zones, err := database.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones() error = %v", err)
	}
	if len(zones) != 1 || zones[0].Name != name {
		t.Fatalf("zones = %+v, want only %q", zones, name)
	}
}

func TestRecoverInterruptedRestoreUsesTheDurableJournal(t *testing.T) {
	ctx := context.Background()
	configurationPath := newBackupDeployment(t)
	original, err := os.ReadFile(configurationPath)
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := beginRestoreRollback(ctx, configurationPath, false)
	if err != nil {
		t.Fatalf("beginRestoreRollback() error = %v", err)
	}
	if rollback == nil {
		t.Fatal("beginRestoreRollback() returned no journal")
	}
	if err := os.WriteFile(configurationPath, []byte("not valid TOML"), 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := recoverInterruptedRestore(ctx, configurationPath)
	if err != nil {
		t.Fatalf("recoverInterruptedRestore() error = %v", err)
	}
	if !recovered {
		t.Fatal("recoverInterruptedRestore() did not find the journal")
	}
	contents, err := os.ReadFile(configurationPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != string(original) {
		t.Fatalf("recovered configuration differs from %s", filepath.Base(configurationPath))
	}
}

// The operator's passphrase opens every archive they ever made with it, so it
// must not sit on disk beside the staged copy. The staged archive is resealed
// with a one-time key, and the options that shape the restore ride along.
func TestStageRestoreKeepsThePassphraseOffDiskAndCarriesItsOptions(t *testing.T) {
	ctx := context.Background()
	sourcePath := newBackupDeployment(t)
	sealed, err := CreateBackup(ctx, BackupOptions{ConfigurationPath: sourcePath, Passphrase: backupTestPassphrase})
	if err != nil {
		t.Fatalf("CreateBackup() error = %v", err)
	}
	sealed = backupWithZoneName(t, sealed, "restored.test")
	targetPath := newBackupDeployment(t)
	if _, err := StageRestore(ctx, RestoreOptions{
		ConfigurationPath: targetPath,
		Contents:          sealed,
		Passphrase:        backupTestPassphrase,
		KeepConfiguration: true,
		Sections:          []string{backup.SectionZones},
	}); err != nil {
		t.Fatalf("StageRestore() error = %v", err)
	}
	for _, suffix := range []string{pendingRestoreMarkerSuffix, pendingRestoreArchiveSuffix} {
		contents, err := os.ReadFile(targetPath + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(contents), backupTestPassphrase) {
			t.Fatalf("%s holds the operator's passphrase", suffix)
		}
	}
	staged, err := os.ReadFile(targetPath + pendingRestoreArchiveSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backup.Decode(staged, backupTestPassphrase); err == nil {
		t.Fatal("staged archive still opens with the operator's passphrase")
	}
	var marker stagedRestore
	contents, _ := os.ReadFile(targetPath + pendingRestoreMarkerSuffix)
	if err := json.Unmarshal(contents, &marker); err != nil {
		t.Fatal(err)
	}
	if marker.Key == "" || marker.Passphrase != "" || !slices.Equal(marker.Sections, []string{backup.SectionZones}) {
		t.Fatalf("marker = %+v", marker)
	}
	if applied, err := applyStagedRestore(ctx, targetPath); err != nil || !applied {
		t.Fatalf("applyStagedRestore() = %t, %v", applied, err)
	}
	assertOnlyZone(t, targetPath, "restored.test")
}

// A restore that kills the node while it applies used to be claimed again on
// every start, crashing it in a loop. After one retry it is discarded.
func TestApplyStagedRestoreGivesUpAfterRepeatedInterruptedStarts(t *testing.T) {
	ctx := context.Background()
	sourcePath := newBackupDeployment(t)
	sealed, err := CreateBackup(ctx, BackupOptions{ConfigurationPath: sourcePath, Passphrase: backupTestPassphrase})
	if err != nil {
		t.Fatalf("CreateBackup() error = %v", err)
	}
	sealed = backupWithZoneName(t, sealed, "never.test")
	targetPath := newBackupDeployment(t)
	if _, err := StageRestore(ctx, RestoreOptions{
		ConfigurationPath: targetPath, Contents: sealed, Passphrase: backupTestPassphrase, KeepConfiguration: true,
	}); err != nil {
		t.Fatalf("StageRestore() error = %v", err)
	}
	var marker stagedRestore
	contents, _ := os.ReadFile(targetPath + pendingRestoreMarkerSuffix)
	if err := json.Unmarshal(contents, &marker); err != nil {
		t.Fatal(err)
	}
	marker.Attempts = maximumStagedRestoreAttempts
	contents, _ = json.Marshal(marker)
	if err := os.WriteFile(targetPath+applyingRestoreMarkerSuffix, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(targetPath + pendingRestoreMarkerSuffix); err != nil {
		t.Fatal(err)
	}
	if applied, err := applyStagedRestore(ctx, targetPath); applied || !errors.Is(err, errStagedRestoreAbandoned) {
		t.Fatalf("applyStagedRestore() = %t, %v; want it abandoned", applied, err)
	}
	assertOnlyZone(t, targetPath, "example.test")
	for _, suffix := range []string{applyingRestoreMarkerSuffix, pendingRestoreArchiveSuffix} {
		if _, err := os.Stat(targetPath + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s remains: %v", suffix, err)
		}
	}
	if applied, err := applyStagedRestore(ctx, targetPath); applied || err != nil {
		t.Fatalf("next start = %t, %v; want nothing to do", applied, err)
	}
}

// Restoring cluster state or ACME material leaves exactly the archive's files,
// so neither a restore nor the rollback of a failed one keeps the node's old
// membership or certificates around. A directory that holds the configuration
// or the database is never pruned.
func TestRestoreRemovesStaleClusterAndACMEFiles(t *testing.T) {
	ctx := context.Background()
	sourcePath := newBackupDeployment(t)
	sealed, err := CreateBackup(ctx, BackupOptions{ConfigurationPath: sourcePath, Passphrase: backupTestPassphrase})
	if err != nil {
		t.Fatalf("CreateBackup() error = %v", err)
	}
	targetPath := newBackupDeployment(t)
	data := filepath.Join(filepath.Dir(targetPath), "data")
	staleCluster := filepath.Join(data, "cluster", "node-key.pem")
	staleACME := filepath.Join(data, "tls", "acme", "certificates", "old.pem")
	writeBackupFile(t, staleCluster, "old node key")
	writeBackupFile(t, staleACME, "old certificate")
	if _, err := RestoreBackup(ctx, RestoreOptions{
		ConfigurationPath: targetPath, Contents: sealed, Passphrase: backupTestPassphrase, KeepConfiguration: true,
	}); err != nil {
		t.Fatalf("RestoreBackup() error = %v", err)
	}
	for _, stale := range []string{staleCluster, staleACME} {
		if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s survived the restore: %v", stale, err)
		}
	}
	for _, kept := range []string{filepath.Join(data, "cluster", "cluster.json"), filepath.Join(data, "tls", "acme", "account.key")} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("restored %s missing: %v", kept, err)
		}
	}

	written := map[string]struct{}{}
	if err := pruneRestoredTree(data, written, []string{filepath.Join(data, "sable.db")}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(data, "sable.db")); err != nil {
		t.Fatalf("pruning a directory holding the database deleted it: %v", err)
	}
	if !pathWithin(string(os.PathSeparator), filepath.Join(data, "sable.db")) {
		t.Fatal("root directory must recognize protected paths beneath it")
	}
	uriConfig := config.Defaults()
	uriConfig.Database.Driver = "sqlite"
	uriConfig.Database.DSN = "file:data/sable.db?_pragma=busy_timeout(5000)"
	if !slices.Contains(protectedRestorePaths(uriConfig, filepath.Dir(targetPath)), filepath.Join(data, "sable.db")) {
		t.Fatal("file: SQLite URI DSN was not protected during restore pruning")
	}
	staleTrust := filepath.Join(data, "cluster", "pki", "cluster-ca.pem")
	writeBackupFile(t, staleTrust, "stale trust anchor")
	standaloneArchive := backup.Archive{}
	standaloneConfig := config.Defaults()
	standaloneConfig.Cluster.DataDirectory = filepath.Join(data, "cluster")
	if _, err := restoreCluster(standaloneArchive, standaloneConfig, filepath.Dir(targetPath)); err != nil {
		t.Fatalf("restoreCluster() error = %v", err)
	}
	if _, err := os.Stat(staleTrust); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale cluster trust anchor survived standalone restore: %v", err)
	}
}
