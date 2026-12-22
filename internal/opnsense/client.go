// Package opnsense reads interfaces, DHCP leases and reservations, and the
// devices on the network from an OPNsense firewall's API, so Sable can publish
// them as authoritative DNS records the same way it does for UniFi.
//
// It only ever sends GET requests. OPNsense grants API access per page, not
// per method, so the key it is given could also change those pages; Sable
// never asks it to.
package opnsense

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/drudge/sable/internal/outbound"
)

const (
	// DefaultRequestTimeout is how long one API request may take when the
	// operator has not chosen a limit.
	DefaultRequestTimeout = 30 * time.Second
	maximumResponseSize   = 32 << 20
	userAgent             = "Sable DNS OPNsense synchronizer"
)

// ErrUnauthorized reports an API key and secret the firewall rejected.
var ErrUnauthorized = errors.New("opnsense rejected the API key and secret")

// errForbidden marks an endpoint the key has no privilege for. Most endpoints
// are optional, so the reader skips them; ErrNoLeaseSource says when none of
// the lease endpoints answered.
var errForbidden = errors.New("the API key has no privilege for this page")

// errNotFound marks an endpoint this OPNsense version does not have.
var errNotFound = errors.New("not found")

// ErrNoLeaseSource reports that neither Dnsmasq nor Kea would list leases or
// reservations, which is almost always a key without those privileges.
var ErrNoLeaseSource = errors.New("opnsense listed no DHCP leases or reservations: give the API user the Dnsmasq or Kea privilege")

// Credentials are an OPNsense API key and its secret, sent as HTTP Basic
// authentication.
type Credentials struct {
	Key    string `json:"key,omitempty"`
	Secret string `json:"secret,omitempty"`
}

// Configured reports whether both halves are present.
func (credentials Credentials) Configured() bool {
	return strings.TrimSpace(credentials.Key) != "" && strings.TrimSpace(credentials.Secret) != ""
}

// Options describe one firewall.
type Options struct {
	URL         string
	Credentials Credentials
	// CAFile pins the firewall's certificate authority. OPNsense ships a
	// self-signed certificate, so operators either pin it here or accept the
	// risk with InsecureSkipVerify.
	CAFile             string
	InsecureSkipVerify bool
	// Timeout limits each request. Zero means DefaultRequestTimeout.
	Timeout time.Duration
	// Now reads the clock, so tests can judge lease expiry. Nil means
	// time.Now.
	Now func() time.Time
}

// Client reads inventory from an OPNsense firewall.
type Client struct {
	baseURL     *url.URL
	credentials Credentials
	http        *http.Client
	now         func() time.Time
}

// New builds a client. It fails fast on an unusable URL, missing credentials,
// or an unreadable CA file, so setup can report the problem before any
// network call.
func New(options Options) (*Client, error) {
	raw := strings.TrimSpace(options.URL)
	if raw == "" {
		return nil, errors.New("firewall URL is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("firewall URL: %w", err)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, fmt.Errorf("firewall URL scheme %q must be http or https", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, errors.New("firewall URL must include a host")
	}
	if !options.Credentials.Configured() {
		return nil, errors.New("an API key and its secret are required")
	}
	tlsConfig, err := tlsConfig(options)
	if err != nil {
		return nil, err
	}
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = DefaultRequestTimeout
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	return &Client{
		baseURL:     &url.URL{Scheme: parsed.Scheme, Host: parsed.Host},
		credentials: options.Credentials,
		now:         now,
		http: &http.Client{
			Timeout: timeout,
			// The key rides in the Authorization header, which must not
			// follow a redirect to another host.
			CheckRedirect: outbound.CheckRedirect,
			Transport: &http.Transport{
				TLSClientConfig:     tlsConfig,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
	}, nil
}

func tlsConfig(options Options) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: options.InsecureSkipVerify}
	path := strings.TrimSpace(options.CAFile)
	if path == "" {
		return config, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read firewall CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("firewall CA file %s contains no certificates", path)
	}
	config.RootCAs = pool
	return config, nil
}

// Close lets go of the client's idle connections. The client still works
// afterwards.
func (client *Client) Close() { client.http.CloseIdleConnections() }

// Version reads the firewall's version, such as "OPNsense 26.7-amd64". It
// uses the dashboard's system information rather than the firmware status,
// whose privilege would also let the key run updates.
func (client *Client) Version(ctx context.Context) (string, error) {
	var payload struct {
		Versions []string `json:"versions"`
	}
	if err := client.get(ctx, "diagnostics/system/system_information", &payload); err != nil {
		return "", err
	}
	for _, version := range payload.Versions {
		if strings.HasPrefix(version, "OPNsense") {
			return version, nil
		}
	}
	return "", errors.New("opnsense did not report its version")
}

// get reads one API endpoint into target. A search endpoint is asked for
// every row at once; get fails rather than return part of a list, since a
// missing host would have its records removed.
func (client *Client) get(ctx context.Context, endpoint string, target any) error {
	address := client.baseURL.JoinPath("api", endpoint)
	if strings.Contains(endpoint, "search") {
		address.RawQuery = url.Values{"current": {"1"}, "rowCount": {"-1"}}.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return fmt.Errorf("build firewall request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent)
	request.SetBasicAuth(strings.TrimSpace(client.credentials.Key), strings.TrimSpace(client.credentials.Secret))
	response, err := client.http.Do(request)
	if err != nil {
		var urlError *url.Error
		if errors.As(err, &urlError) {
			err = urlError.Err
		}
		return fmt.Errorf("contact firewall: %w", err)
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusUnauthorized:
		drain(response.Body)
		return ErrUnauthorized
	case response.StatusCode == http.StatusForbidden:
		drain(response.Body)
		return fmt.Errorf("%s: %w", endpoint, errForbidden)
	case response.StatusCode == http.StatusNotFound:
		drain(response.Body)
		return fmt.Errorf("%s: %w", endpoint, errNotFound)
	case response.StatusCode < 200 || response.StatusCode >= 300:
		drain(response.Body)
		return fmt.Errorf("firewall returned %s for %s", response.Status, endpoint)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumResponseSize+1))
	if err != nil {
		return fmt.Errorf("read firewall response: %w", err)
	}
	if len(body) > maximumResponseSize {
		return fmt.Errorf("firewall response for %s exceeds %d MiB", endpoint, maximumResponseSize>>20)
	}
	if err := json.Unmarshal(body, target); err != nil {
		return fmt.Errorf("decode firewall response for %s: %w", endpoint, err)
	}
	if list, ok := target.(interface{ complete() bool }); ok && !list.complete() {
		return fmt.Errorf("firewall returned only part of %s", endpoint)
	}
	return nil
}

// optional reports whether err only says the endpoint is unavailable to this
// key or this version, which a reader can live without.
func optional(err error) bool {
	return errors.Is(err, errForbidden) || errors.Is(err, errNotFound)
}

func drain(body io.Reader) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 1<<20))
}
