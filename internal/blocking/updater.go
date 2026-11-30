package blocking

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drudge/sable/internal/outbound"
)

const maximumDownloadedListBytes = 128 << 20

type RemoteSource struct {
	Name string
	URL  string
	Path string
}

type UpdateStatus struct {
	LastUpdate time.Time
	NextUpdate time.Time
	Updating   bool
	// Sources carries per-source download health, ordered by list name.
	Sources []SourceHealth
	// Degraded counts sources whose most recent download attempt failed.
	Degraded int
}

type stagedBlockListFile struct {
	temporary string
	target    string
	backup    string
}

type Updater struct {
	baseDirectory string
	client        *http.Client
	updateMu      sync.Mutex
	lastUpdate    atomic.Int64
	nextUpdate    atomic.Int64
	updating      atomic.Bool
	wake          chan struct{}
	health        *healthTracker
	now           func() time.Time
	// abuseCHKey looks up the abuse.ch Auth-Key when a list URL carries
	// AbuseCHKeyPlaceholder. It holds a func(context.Context) string.
	abuseCHKey atomic.Value
}

// ErrAbuseCHKeyMissing is returned for a list that needs an abuse.ch Auth-Key
// when none is stored.
var ErrAbuseCHKeyMissing = errors.New("an abuse.ch Auth-Key is required; add one in Settings → Blocking")

// ErrAbuseCHKeyHost is returned for a list URL that asks for the abuse.ch
// Auth-Key anywhere but abuse.ch's own HTTPS API.
var ErrAbuseCHKeyHost = errors.New("the abuse.ch Auth-Key is only sent to https://" + abuseCHKeyHost)

func NewUpdater(baseDirectory string) *Updater {
	return &Updater{
		baseDirectory: baseDirectory,
		// Some list URLs carry the abuse.ch Auth-Key in their path, and the
		// shared redirect policy is what keeps a redirect from handing that
		// URL on as a Referer.
		client: &http.Client{Timeout: 45 * time.Second, CheckRedirect: outbound.CheckRedirect},
		wake:   make(chan struct{}, 1),
		health: newHealthTracker(),
		now:    time.Now,
	}
}

// SetAbuseCHKey gives the updater the abuse.ch Auth-Key lookup that list URLs
// with AbuseCHKeyPlaceholder are completed with.
func (updater *Updater) SetAbuseCHKey(lookup func(context.Context) string) {
	updater.abuseCHKey.Store(lookup)
}

// requestURL fills the abuse.ch Auth-Key into a list URL and returns the key
// too, so whatever reports a failure can keep it out of the message.
func (updater *Updater) requestURL(ctx context.Context, source RemoteSource) (string, string, error) {
	if !NeedsAbuseCHKey(source.URL) {
		return source.URL, "", nil
	}
	// Validation refuses these too; this covers a hand-edited sable.toml.
	if !AbuseCHKeyAllowed(source.URL) {
		return "", "", fmt.Errorf("download block list %q: %w", source.Name, ErrAbuseCHKeyHost)
	}
	lookup, _ := updater.abuseCHKey.Load().(func(context.Context) string)
	key := ""
	if lookup != nil {
		key = strings.TrimSpace(lookup(ctx))
	}
	if key == "" {
		return "", "", fmt.Errorf("download block list %q: %w", source.Name, ErrAbuseCHKeyMissing)
	}
	return strings.ReplaceAll(source.URL, AbuseCHKeyPlaceholder, url.PathEscape(key)), key, nil
}

// redactedError hides a secret that an HTTP error would otherwise quote as
// part of the request URL.
type redactedError struct {
	err    error
	secret string
}

func (redacted redactedError) Error() string {
	message := strings.ReplaceAll(redacted.err.Error(), url.PathEscape(redacted.secret), "<redacted>")
	return strings.ReplaceAll(message, redacted.secret, "<redacted>")
}

func (redacted redactedError) Unwrap() error { return redacted.err }

func (updater *Updater) Status() UpdateStatus {
	sources := updater.health.snapshot()
	degraded := 0
	for _, source := range sources {
		if !source.Healthy() {
			degraded++
		}
	}
	return UpdateStatus{
		LastUpdate: unixTime(updater.lastUpdate.Load()),
		NextUpdate: unixTime(updater.nextUpdate.Load()),
		Updating:   updater.updating.Load(),
		Sources:    sources,
		Degraded:   degraded,
	}
}

// RetryAt returns the soonest pending backoff deadline across failing sources,
// or the zero time when no source is waiting to be retried.
func (updater *Updater) RetryAt() time.Time {
	return updater.health.earliestRetry(updater.now())
}

// ClearBackoff drops every pending retry delay. An operator asking for a
// refresh should not be told to wait out a backoff window.
func (updater *Updater) ClearBackoff() { updater.health.clearBackoff() }

func (updater *Updater) Schedule(next time.Time) {
	updater.SetNext(next)
	select {
	case updater.wake <- struct{}{}:
	default:
	}
}

func (updater *Updater) SetNext(next time.Time) {
	if next.IsZero() {
		updater.nextUpdate.Store(0)
	} else {
		updater.nextUpdate.Store(next.Unix())
	}
}

func (updater *Updater) Wake() <-chan struct{} { return updater.wake }

func (updater *Updater) Download(ctx context.Context, source RemoteSource) error {
	updater.updateMu.Lock()
	defer updater.updateMu.Unlock()
	updater.updating.Store(true)
	defer updater.updating.Store(false)

	temporary, target, err := updater.downloadSource(ctx, source)
	if err != nil {
		return err
	}
	defer os.Remove(temporary)
	if err := os.Rename(temporary, target); err != nil {
		return fmt.Errorf("activate block list %q: %w", source.Name, err)
	}
	updater.lastUpdate.Store(updater.now().Unix())
	return nil
}

// Refresh downloads every configured source that is not waiting out a retry
// backoff, then swaps the successful downloads into place and recompiles.
//
// A source that fails is recorded, backed off, and skipped rather than
// aborting the whole refresh, so one dead URL cannot freeze updates for every
// other list. A source with no cached copy on disk is still fatal, because the
// compiler cannot build a table from a file that does not exist.
func (updater *Updater) Refresh(ctx context.Context, sources []RemoteSource, activate func(context.Context) error) error {
	updater.updateMu.Lock()
	defer updater.updateMu.Unlock()
	updater.updating.Store(true)
	defer updater.updating.Store(false)

	updater.health.retain(sources)
	activated, err := updater.refresh(ctx, sources, true, activate)
	if activated {
		updater.lastUpdate.Store(updater.now().Unix())
	}
	return err
}

// RefreshSource downloads one source now, even while it is waiting out a
// retry backoff, and recompiles with it. The other sources, their health, and
// the time of the last full update are left alone.
func (updater *Updater) RefreshSource(ctx context.Context, source RemoteSource, activate func(context.Context) error) error {
	updater.updateMu.Lock()
	defer updater.updateMu.Unlock()
	updater.updating.Store(true)
	defer updater.updating.Store(false)

	_, err := updater.refresh(ctx, []RemoteSource{source}, false, activate)
	return err
}

// refresh downloads the sources, swaps the successful downloads into place,
// and recompiles. It reports whether the recompile ran. With honorBackoff, a
// source waiting out a retry delay keeps its cached copy instead.
func (updater *Updater) refresh(ctx context.Context, sources []RemoteSource, honorBackoff bool, activate func(context.Context) error) (bool, error) {
	staged := make([]stagedBlockListFile, 0, len(sources))
	defer func() {
		for _, file := range staged {
			_ = os.Remove(file.temporary)
			_ = os.Remove(file.backup)
		}
	}()
	var downloadErrors []error
	for _, source := range sources {
		if health, found := updater.health.get(source.URL); honorBackoff && found && health.InBackoff(updater.now()) {
			if _, err := os.Stat(updater.targetPath(source)); err == nil {
				continue
			}
		}
		temporary, target, err := updater.downloadSource(ctx, source)
		if err != nil {
			if _, statErr := os.Stat(updater.targetPath(source)); statErr != nil {
				// Nothing cached to fall back to, so the compile would fail
				// anyway. Abort before touching any other list.
				return false, err
			}
			downloadErrors = append(downloadErrors, err)
			continue
		}
		staged = append(staged, stagedBlockListFile{temporary: temporary, target: target})
	}
	if len(staged) == 0 {
		return false, errors.Join(downloadErrors...)
	}
	for index := range staged {
		file := &staged[index]
		if _, err := os.Stat(file.target); err == nil {
			backup, err := os.CreateTemp(filepath.Dir(file.target), ".sable-blocklist-backup-*")
			if err != nil {
				return false, fmt.Errorf("prepare block list rollback: %w", err)
			}
			file.backup = backup.Name()
			if err := backup.Close(); err != nil {
				return false, fmt.Errorf("prepare block list rollback: %w", err)
			}
			if err := os.Remove(file.backup); err != nil {
				return false, fmt.Errorf("prepare block list rollback: %w", err)
			}
			if err := os.Rename(file.target, file.backup); err != nil {
				return false, fmt.Errorf("preserve block list: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("inspect block list: %w", err)
		}
		if err := os.Rename(file.temporary, file.target); err != nil {
			updater.restore(staged[:index+1])
			return false, fmt.Errorf("activate downloaded block list: %w", err)
		}
		file.temporary = ""
	}
	if err := activate(ctx); err != nil {
		updater.restore(staged)
		return false, fmt.Errorf("activate updated block lists: %w", err)
	}
	return true, errors.Join(downloadErrors...)
}

// targetPath resolves the on-disk cache file for a source.
func (updater *Updater) targetPath(source RemoteSource) string {
	target := source.Path
	if !filepath.IsAbs(target) {
		target = filepath.Join(updater.baseDirectory, target)
	}
	return filepath.Clean(target)
}

// downloadSource downloads a source and records the outcome against its
// health history.
func (updater *Updater) downloadSource(ctx context.Context, source RemoteSource) (string, string, error) {
	started := updater.now()
	updater.health.recordAttempt(source, started)
	temporary, target, written, err := updater.downloadTemporary(ctx, source)
	if err != nil {
		updater.health.recordFailure(source, updater.now(), err)
		return "", "", err
	}
	finished := updater.now()
	updater.health.recordSuccess(source, finished, written, finished.Sub(started))
	return temporary, target, nil
}

func (updater *Updater) downloadTemporary(ctx context.Context, source RemoteSource) (string, string, int64, error) {
	requestURL, secret, err := updater.requestURL(ctx, source)
	if err != nil {
		return "", "", 0, err
	}
	temporary, target, written, err := updater.fetch(ctx, source, requestURL)
	if err != nil && secret != "" {
		err = redactedError{err: err, secret: secret}
	}
	return temporary, target, written, err
}

func (updater *Updater) fetch(ctx context.Context, source RemoteSource, requestURL string) (string, string, int64, error) {
	if err := ValidateURL(source.URL); err != nil {
		return "", "", 0, fmt.Errorf("block list %q URL: %w", source.Name, err)
	}
	target := updater.targetPath(source)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return "", "", 0, fmt.Errorf("create block list directory: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return "", "", 0, fmt.Errorf("build block list request: %w", err)
	}
	request.Header.Set("User-Agent", "Sable DNS block-list updater")
	response, err := updater.client.Do(request)
	if err != nil {
		return "", "", 0, blockListDownloadError(source, err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", "", 0, fmt.Errorf("download block list %q: server returned %s", source.Name, response.Status)
	}
	temporary, err := os.CreateTemp(filepath.Dir(target), ".sable-blocklist-download-*")
	if err != nil {
		return "", "", 0, fmt.Errorf("create block list download: %w", err)
	}
	temporaryPath := temporary.Name()
	removeTemporary := true
	defer func() {
		_ = temporary.Close()
		if removeTemporary {
			_ = os.Remove(temporaryPath)
		}
	}()
	written, err := io.Copy(temporary, io.LimitReader(response.Body, maximumDownloadedListBytes+1))
	if err != nil {
		return "", "", 0, fmt.Errorf("write block list %q: %w", source.Name, err)
	}
	if written > maximumDownloadedListBytes {
		return "", "", 0, fmt.Errorf("block list %q exceeds the %d MiB limit", source.Name, maximumDownloadedListBytes>>20)
	}
	if err := temporary.Chmod(0o644); err != nil {
		return "", "", 0, fmt.Errorf("set block list permissions: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return "", "", 0, fmt.Errorf("sync block list: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return "", "", 0, fmt.Errorf("close block list: %w", err)
	}
	removeTemporary = false
	return temporaryPath, target, written, nil
}

func blockListDownloadError(source RemoteSource, err error) error {
	var dnsError *net.DNSError
	if errors.As(err, &dnsError) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		hint := "check the host's DNS settings and that the list hostname is correct"
		if dnsError.Server == "127.0.0.11:53" || dnsError.Server == "127.0.0.11" {
			hint = "Docker DNS lookup failed; configure working DNS servers for the container using --dns or Compose dns, independent of Sable"
		}
		return fmt.Errorf("download block list %q: %s: %w", source.Name, hint, err)
	}
	return fmt.Errorf("download block list %q: %w", source.Name, err)
}

func (updater *Updater) restore(staged []stagedBlockListFile) {
	for index := len(staged) - 1; index >= 0; index-- {
		file := staged[index]
		_ = os.Remove(file.target)
		if file.backup != "" {
			_ = os.Rename(file.backup, file.target)
		}
	}
}

func unixTime(value int64) time.Time {
	if value == 0 {
		return time.Time{}
	}
	return time.Unix(value, 0)
}
