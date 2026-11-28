// Package update replaces an installed Sable executable with a published
// GitHub release build for the running platform.
package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/drudge/sable/internal/outbound"
	"github.com/drudge/sable/internal/version"
)

const (
	defaultRepository    = "drudge/sable"
	defaultAPIBaseURL    = "https://api.github.com"
	checksumsAssetName   = "checksums.txt"
	maximumMetadataBytes = 8 << 20
	maximumArchiveBytes  = 512 << 20
	downloadTimeout      = 10 * time.Minute
	// BinaryPathEnvironment overrides the executable replaced by the console
	// updater. The container launcher sets it to a path in the data volume when
	// web updates are explicitly enabled.
	BinaryPathEnvironment = "SABLE_UPDATE_BINARY_PATH"
)

var errMissingExecutable = errors.New("release archive does not contain the Sable executable")

// ErrUpdateInProgress reports that another check or installation is running.
var ErrUpdateInProgress = errors.New("an update is already running")

// ErrDevelopmentBuild prevents local builds from replacing themselves with releases.
var ErrDevelopmentBuild = errors.New("Update checks and installation are disabled for development builds. Rebuild from source to update Sable.")

type Options struct {
	// ReleaseStore retains release notes across process restarts.
	ReleaseStore ReleaseStore
	Logger       *slog.Logger
	// RestartManaged asserts that an external supervisor restarts this process after exit.
	RestartManaged bool
	// Repository is the GitHub owner/name pair that publishes Sable releases.
	Repository string
	// APIBaseURL is the GitHub API root. Tests override it.
	APIBaseURL string
	// Version pins a specific release tag instead of the newest one.
	Version string
	// PreRelease allows pre-release builds to be selected.
	PreRelease bool
	// CheckOnly reports the available release without installing it.
	CheckOnly bool
	// Restart restarts the systemd service after a successful replacement.
	Restart bool
	// BinaryPath overrides the executable that is replaced.
	BinaryPath string
	// MirrorBinaryPath receives the same verified executable before BinaryPath.
	// The root CLI uses it for an opt-in systemd service whose executable lives
	// outside the system PATH.
	MirrorBinaryPath string
	// Resolver resolves GitHub's host names before the host's resolver is
	// tried. The running server passes its own DNS handler. It is ignored
	// when Client is set.
	Resolver outbound.Resolver
	Client   *http.Client
	Output   io.Writer
}

type Result struct {
	CurrentVersion string
	LatestVersion  string
	Tag            string
	ReleaseURL     string
	ReleaseNotes   string
	// Releases are every release after the running one up to the latest,
	// newest first, when the latest is newer.
	Releases       []ReleaseNote
	AssetName      string
	BinaryPath     string
	PreRelease     bool
	UpToDate       bool
	Applied        bool
	Restarted      bool
	ServiceManaged bool
}

func (options Options) withDefaults() Options {
	if strings.TrimSpace(options.Repository) == "" {
		options.Repository = defaultRepository
	}
	if strings.TrimSpace(options.APIBaseURL) == "" {
		options.APIBaseURL = defaultAPIBaseURL
	}
	if options.Client == nil {
		options.Client = outbound.HTTPClient(options.Resolver, downloadTimeout, outbound.Anywhere)
	}
	if options.Output == nil {
		options.Output = io.Discard
	}
	return options
}

// Apply downloads the selected release for the running platform, verifies it
// against the published checksums, and replaces the installed executable.
func Apply(ctx context.Context, options Options) (Result, error) {
	options = options.withDefaults()
	current := version.Current().Release
	if version.Current().Development() {
		return Result{CurrentVersion: current}, ErrDevelopmentBuild
	}
	selected, candidates, err := resolveRelease(ctx, options)
	if err != nil {
		return Result{}, err
	}
	releaseVersion := strings.TrimPrefix(selected.TagName, "v")
	result := Result{
		CurrentVersion: current,
		LatestVersion:  releaseVersion,
		Tag:            selected.TagName,
		ReleaseURL:     selected.HTMLURL,
		ReleaseNotes:   selected.Body,
		PreRelease:     selected.PreRelease,
	}
	if strings.TrimSpace(options.Version) == "" && !isNewer(releaseVersion, current) {
		result.UpToDate = true
		return result, nil
	}
	if strings.TrimSpace(options.Version) == "" {
		if candidates == nil {
			// The stable channel asked only for the latest release. Listing
			// the rest is a courtesy, so a failure keeps the latest's notes.
			candidates, _ = fetchReleases(ctx, options)
		}
		result.Releases = releasesSince(candidates, selected, current, options.PreRelease)
	}
	if options.CheckOnly {
		return result, nil
	}
	binaryPath, err := targetBinaryPath(options.BinaryPath)
	if err != nil {
		return result, err
	}
	result.BinaryPath = binaryPath
	asset, err := selectAsset(selected, releaseVersion)
	if err != nil {
		return result, err
	}
	result.AssetName = asset.Name
	checksums, found := findAsset(selected, checksumsAssetName)
	if !found {
		return result, fmt.Errorf("release %s does not publish %s", selected.TagName, checksumsAssetName)
	}
	fmt.Fprintf(options.Output, "Downloading %s...\n", asset.Name)
	archive, err := download(ctx, options, asset.DownloadURL)
	if err != nil {
		return result, err
	}
	publishedChecksums, err := download(ctx, options, checksums.DownloadURL)
	if err != nil {
		return result, err
	}
	expected, err := expectedChecksum(publishedChecksums, asset.Name)
	if err != nil {
		return result, err
	}
	if err := verifyChecksum(archive, expected); err != nil {
		return result, fmt.Errorf("%s: %w", asset.Name, err)
	}
	executable, err := extractExecutable(asset.Name, archive)
	if err != nil {
		return result, err
	}
	if mirrorPath := strings.TrimSpace(options.MirrorBinaryPath); mirrorPath != "" && mirrorPath != binaryPath {
		if err := replaceExecutable(ctx, mirrorPath, executable); err != nil {
			return result, fmt.Errorf("update the Sable service executable: %w", err)
		}
	}
	if err := replaceExecutable(ctx, binaryPath, executable); err != nil {
		return result, err
	}
	result.Applied = true
	if !options.Restart {
		return result, nil
	}
	restarted, managed, err := restartService(ctx, options.Output)
	if err != nil {
		return result, err
	}
	result.Restarted = restarted
	result.ServiceManaged = managed
	return result, nil
}

func download(ctx context.Context, options Options, downloadURL string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build download request: %w", err)
	}
	request.Header.Set("Accept", "application/octet-stream")
	request.Header.Set("User-Agent", "sable/"+version.Current().Release)
	response, err := options.Client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", downloadURL, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: %s", downloadURL, response.Status)
	}
	contents, err := io.ReadAll(io.LimitReader(response.Body, maximumArchiveBytes))
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", downloadURL, err)
	}
	return contents, nil
}

// targetBinaryPath resolves the executable that the update replaces.
func targetBinaryPath(override string) (string, error) {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return trimmed, nil
	}
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate running Sable executable: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	if isTemporaryBuild(executable) {
		return "", fmt.Errorf("the running executable %s is a temporary build; run update from an installed Sable executable", executable)
	}
	return executable, nil
}

// Installable reports whether this process can replace the installed
// executable, and explains why it cannot when that is the case. Replacing the
// executable renames a staged file over it, so the check is whether the
// directory holding it accepts a new file.
func Installable(binaryPath string) error {
	if version.Current().Development() {
		return ErrDevelopmentBuild
	}
	path, err := targetBinaryPath(binaryPath)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	probe, err := os.CreateTemp(directory, ".sable-update-probe-*")
	if err != nil {
		return describeStagingError(directory, err)
	}
	probe.Close()
	return os.Remove(probe.Name())
}

// BlockedError reports that this process cannot replace its own executable.
// Reason is a whole sentence written for an operator; the wrapped error keeps
// the syscall detail for logs.
type BlockedError struct {
	Directory string
	Reason    string
	Err       error
}

func (blocked *BlockedError) Error() string { return blocked.Reason + " (" + blocked.Err.Error() + ")" }

func (blocked *BlockedError) Unwrap() error { return blocked.Err }

// describeStagingError turns a failure to stage the download into something an
// operator can act on. Sable's own systemd unit mounts the filesystem
// read-only outside its data and configuration directories, and container
// images are commonly run the same way, so a running server often cannot
// replace its own executable even though the release itself is fine.
func describeStagingError(directory string, err error) error {
	switch {
	case errors.Is(err, syscall.EROFS):
		return &BlockedError{Directory: directory, Err: err, Reason: fmt.Sprintf(
			"%s is read-only for the running server, so it cannot replace its own executable. "+
				"Install this release with sudo sable update, or by pulling a newer container image.",
			directory,
		)}
	case errors.Is(err, os.ErrPermission):
		return &BlockedError{Directory: directory, Err: err, Reason: fmt.Sprintf(
			"The running server is not allowed to write to %s, so it cannot replace its own executable. "+
				"Install this release with sudo sable update.",
			directory,
		)}
	default:
		return fmt.Errorf("stage the downloaded Sable executable: %w", err)
	}
}

func isTemporaryBuild(executable string) bool {
	temporaryRoot := os.TempDir()
	if resolved, err := filepath.EvalSymlinks(temporaryRoot); err == nil {
		temporaryRoot = resolved
	}
	return strings.HasPrefix(executable, strings.TrimSuffix(temporaryRoot, string(os.PathSeparator))+string(os.PathSeparator))
}

// replaceExecutable installs the downloaded build in place, keeping the old
// executable until the replacement is known to run.
func replaceExecutable(ctx context.Context, path string, contents []byte) error {
	directory := filepath.Dir(path)
	mode := os.FileMode(0o755)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	temporary, err := os.CreateTemp(directory, ".sable-update-*"+filepath.Ext(path))
	if err != nil {
		return describeStagingError(directory, err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if _, err := temporary.Write(contents); err != nil {
		temporary.Close()
		return fmt.Errorf("write the downloaded Sable executable: %w", err)
	}
	if err := temporary.Chmod(mode); err != nil {
		temporary.Close()
		return fmt.Errorf("set Sable executable permissions: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("sync the downloaded Sable executable: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close the downloaded Sable executable: %w", err)
	}
	if err := exec.CommandContext(ctx, temporaryPath, "version").Run(); err != nil {
		return fmt.Errorf("the downloaded Sable executable did not run: %w", err)
	}
	previousPath := temporaryPath + ".previous"
	renamedPrevious := true
	if err := os.Rename(path, previousPath); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("move the current Sable executable aside: %w", err)
		}
		renamedPrevious = false
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		if renamedPrevious {
			os.Rename(previousPath, path)
		}
		return fmt.Errorf("replace %s: %w", path, err)
	}
	if renamedPrevious {
		os.Remove(previousPath)
	}
	return nil
}
