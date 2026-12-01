package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/drudge/sable/internal/auth"
	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/oidc"
	"github.com/drudge/sable/internal/outbound"
	"github.com/drudge/sable/internal/version"
	"github.com/drudge/sable/internal/web"
)

// ssoProviderKey is the name an identity is stored under. A link also records
// the issuer it was made under and only answers to that issuer; moving a
// provider to a new hostname keeps its links when the operator confirms it in
// the setup wizard, which moves them with identityLinks.
const ssoProviderKey = "oidc"

// avatarFetchTimeout bounds the profile picture download. It is short because
// a browser is waiting on the sign-in callback while it runs.
const avatarFetchTimeout = 5 * time.Second

// federatedAuthenticator is the part of the authentication service single
// sign-on needs.
type federatedAuthenticator interface {
	FederatedLogin(context.Context, auth.FederatedIdentity, auth.FederatedPolicy, string, string) (auth.Credentials, error)
}

// identityLinks is the part of the store that re-homes single sign-on links
// when the issuer changes.
type identityLinks interface {
	IdentitiesUnderOtherIssuers(context.Context, string, string) (int, error)
	MoveIdentitiesToIssuer(context.Context, string, string) (int, error)
	BindUnboundIdentities(context.Context, string, string) (int, error)
}

// unknownIssuer is recorded on a link made before Sable kept issuers when the
// provider changes and nothing says which issuer made it. It matches no real
// issuer, so the link waits for an operator to move or remake it.
const unknownIssuer = "unknown:"

// ssoService turns the [oidc] configuration section plus the client secret in
// the vault into a working relying party, and rebuilds it whenever either one
// changes.
//
// The provider is rebuilt rather than mutated so an in-flight sign-in keeps
// talking to the configuration it started with.
type ssoService struct {
	config  *config.Manager
	secrets *oidcSecretStore
	auth    federatedAuthenticator
	links   identityLinks
	logger  *slog.Logger
	client  *http.Client
	// pictures fetches profile pictures, whose URL the identity may have set
	// for itself, so it cannot reach this host.
	pictures *http.Client

	mutex         sync.Mutex
	provider      *oidc.Provider
	builtFor      config.OIDC
	builtKey      string
	builtRedirect string
	buildErr      error
}

func newSSOService(
	manager *config.Manager,
	secrets *oidcSecretStore,
	authentication federatedAuthenticator,
	links identityLinks,
	logger *slog.Logger,
	resolver outbound.Resolver,
) *ssoService {
	return &ssoService{
		config: manager, secrets: secrets, auth: authentication, links: links, logger: logger,
		// A sign-in that hangs holds a browser tab and a request goroutine, so
		// the provider gets a bounded window rather than the default of none.
		// The provider itself may run on this host while it is being tried
		// out, and requireSecureURL allows plain HTTP only there.
		client:   outbound.HTTPClient(resolver, 15*time.Second, outbound.Anywhere),
		pictures: outbound.HTTPClient(resolver, avatarFetchTimeout, outbound.LocalNetwork),
	}
}

// settings reads the current [oidc] section.
func (service *ssoService) settings() config.OIDC {
	if service == nil || service.config == nil {
		return config.OIDC{}
	}
	return service.config.Current().Config.OIDC
}

// redirectURLFor resolves the callback for a block of settings. An empty
// override is the normal case in a cluster: the section is identical on every
// node and each one fills in its own host.
func (service *ssoService) redirectURLFor(settings config.OIDC) string {
	if override := strings.TrimSpace(settings.RedirectURL); override != "" {
		return override
	}
	if service == nil || service.config == nil {
		return ""
	}
	return strings.TrimRight(service.config.Current().Config.AdvertisedBaseURL(), "/") + config.OIDCCallbackPath
}

// Enabled reports whether a provider is configured and switched on. The
// sign-in page calls it on every render, so it only reads configuration.
func (service *ssoService) Enabled() bool {
	settings := service.settings()
	return settings.Enabled && strings.TrimSpace(settings.Issuer) != "" && strings.TrimSpace(settings.ClientID) != ""
}

// Label names the provider on the sign-in button.
func (service *ssoService) Label() string { return service.settings().Label() }

// provider returns a relying party built for the current configuration,
// rebuilding it when the settings or the stored secret have changed.
func (service *ssoService) resolveProvider(ctx context.Context) (*oidc.Provider, error) {
	settings := service.settings()
	if !settings.Enabled {
		return nil, errors.New("single sign-on is not enabled")
	}
	secret, err := service.secrets.Get(ctx)
	if err != nil {
		return nil, err
	}

	redirectURL := service.redirectURLFor(settings)

	service.mutex.Lock()
	defer service.mutex.Unlock()
	if service.provider != nil && service.builtKey == secret &&
		service.builtRedirect == redirectURL && reflect.DeepEqual(service.builtFor, settings) {
		return service.provider, service.buildErr
	}
	built, buildErr := oidc.New(oidc.Config{
		Issuer:       settings.Issuer,
		ClientID:     settings.ClientID,
		ClientSecret: secret,
		RedirectURL:  redirectURL,
		Scopes:       settings.Scopes,
		Claims: oidc.ClaimNames{
			Username: settings.UsernameClaim,
			Email:    settings.EmailClaim,
			Groups:   settings.GroupsClaim,
			Picture:  settings.PictureClaim,
		},
		FetchUserInfo:     settings.FetchUserInfo,
		ClockSkew:         settings.ClockSkew.Duration,
		DiscoveryInterval: settings.DiscoveryInterval.Duration,
		HTTPClient:        service.client,
		PictureClient:     service.pictures,
		UserAgent:         "sable/" + version.Release,
	})
	service.provider, service.builtFor, service.builtKey, service.buildErr = built, settings, secret, buildErr
	service.builtRedirect = redirectURL
	if buildErr != nil {
		service.provider = nil
	}
	return built, buildErr
}

// Begin starts a sign-in against the configured provider.
func (service *ssoService) Begin(ctx context.Context, returnTo string) (oidc.Request, error) {
	provider, err := service.resolveProvider(ctx)
	if err != nil {
		return oidc.Request{}, err
	}
	return provider.Begin(ctx, returnTo)
}

// Complete redeems the authorization code and turns the verified identity into
// a Sable session.
func (service *ssoService) Complete(
	ctx context.Context,
	code string,
	request oidc.Request,
	clientIP, userAgent string,
) (auth.Credentials, error) {
	provider, err := service.resolveProvider(ctx)
	if err != nil {
		return auth.Credentials{}, err
	}
	identity, err := provider.Complete(ctx, code, request)
	if err != nil {
		return auth.Credentials{}, err
	}
	settings := service.settings()
	federated := auth.FederatedIdentity{
		Subject:       identity.Subject,
		Username:      identity.Username,
		DisplayName:   identity.DisplayName,
		Email:         identity.Email,
		EmailVerified: identity.EmailVerified,
	}
	if settings.SyncAvatar {
		federated.Avatar, federated.AvatarCleared = service.avatarFor(ctx, provider, identity.Picture)
	}
	return service.auth.FederatedLogin(ctx, federated, auth.FederatedPolicy{
		Provider:            ssoProviderKey,
		Issuer:              identity.Issuer,
		Provision:           settings.Provision,
		LinkByVerifiedEmail: settings.LinkByVerifiedEmail,
		SyncRoles:           settings.SyncRoles,
		ManagedRoles:        settings.ManagedRoles(),
		GrantedRoles:        settings.MappedRoles(identity.Groups),
	}, clientIP, userAgent)
}

// avatarFor downloads the profile picture a verified identity advertises.
//
// The download is bounded and its failure is not: an unreachable image host,
// an oversized file, or something that is not an image at all leaves the
// stored picture exactly as it was, because a broken avatar is not a reason to
// refuse somebody the console. Only a provider that has stopped advertising a
// picture at all clears one.
func (service *ssoService) avatarFor(
	ctx context.Context,
	provider *oidc.Provider,
	pictureURL string,
) (*auth.Avatar, bool) {
	if strings.TrimSpace(pictureURL) == "" {
		return nil, true
	}
	// The picture is fetched on its own deadline. The browser is waiting on
	// the callback, and a provider that serves images slowly should cost the
	// sign-in a couple of seconds rather than the whole request timeout.
	fetchContext, cancel := context.WithTimeout(ctx, avatarFetchTimeout)
	defer cancel()
	picture, err := provider.FetchPicture(fetchContext, pictureURL)
	if err != nil {
		if !errors.Is(err, oidc.ErrNoPicture) {
			service.logger.Warn("read profile picture from the identity provider", "url", pictureURL, "error", err)
		}
		return nil, false
	}
	return &auth.Avatar{
		ContentType: picture.ContentType,
		Data:        picture.Data,
		ETag:        picture.ETag,
		SourceURL:   picture.SourceURL,
	}, false
}

// LogoutURL reports where to send a browser to end the session at the provider
// as well as here, when the operator asked for that and the provider supports
// it.
func (service *ssoService) LogoutURL(ctx context.Context, postLogoutRedirect string) (string, bool) {
	if !service.settings().RPInitiatedLogout {
		return "", false
	}
	provider, err := service.resolveProvider(ctx)
	if err != nil {
		return "", false
	}
	return provider.LogoutURL(ctx, postLogoutRedirect)
}

// Status describes the configured provider without contacting it.
func (service *ssoService) Status(ctx context.Context) web.SSOStatusView {
	settings := service.settings()
	secret, _ := service.secrets.Get(ctx)
	return web.SSOStatusView{
		Configured:       strings.TrimSpace(settings.Issuer) != "" && strings.TrimSpace(settings.ClientID) != "",
		Enabled:          settings.Enabled,
		Label:            settings.Label(),
		Issuer:           settings.Issuer,
		ClientID:         settings.ClientID,
		RedirectURL:      service.redirectURLFor(settings),
		RedirectOverride: settings.RedirectURL,
		Scopes:           settings.Scopes,
		UsernameClaim:    settings.UsernameClaim,
		GroupsClaim:      settings.GroupsClaim,
		Provision:        settings.Provision,
		LinkByEmail:      settings.LinkByVerifiedEmail,
		SyncRoles:        settings.SyncRoles,
		DefaultRoles:     settings.DefaultRoles,
		Mappings:         settings.RoleMappings,
		SecretStored:     secret != "",
	}
}

// Check contacts the provider and reports what it found. The console's test
// action uses it so an operator can confirm a setup without opening a browser
// flow and without waiting for somebody to try signing in.
func (service *ssoService) Check(ctx context.Context) web.SSOStatusView {
	status := service.Status(ctx)
	status.Checked = true
	provider, err := service.resolveProvider(ctx)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	metadata, err := provider.Check(ctx)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	status.Reachable = true
	status.SupportsPKCE = metadata.SupportsPKCE()
	status.EndSession = metadata.EndSessionEndpoint != ""
	return status
}

// Probe contacts a provider that has not been saved yet, so the setup wizard
// can refuse a bad issuer, an unreachable host, or a document that answers for
// somebody else before the operator fills in the rest of the form.
func (service *ssoService) Probe(ctx context.Context, settings config.OIDC, secret string) (web.SSOProbeResult, error) {
	if strings.TrimSpace(secret) == "" {
		// A returning operator leaves the field blank to keep the stored
		// secret. Discovery itself is unauthenticated, so this only matters
		// for what the wizard reports back.
		stored, err := service.secrets.Get(ctx)
		if err != nil {
			return web.SSOProbeResult{}, err
		}
		secret = stored
	}
	candidate, err := oidc.New(oidc.Config{
		Issuer:       settings.Issuer,
		ClientID:     settings.ClientID,
		ClientSecret: secret,
		RedirectURL:  service.redirectURLFor(settings),
		Scopes:       settings.Scopes,
		Claims: oidc.ClaimNames{
			Username: settings.UsernameClaim,
			Email:    settings.EmailClaim,
			Groups:   settings.GroupsClaim,
			Picture:  settings.PictureClaim,
		},
		ClockSkew:  settings.ClockSkew.Duration,
		HTTPClient: service.client,
		UserAgent:  "sable/" + version.Release,
	})
	if err != nil {
		return web.SSOProbeResult{}, err
	}
	metadata, err := candidate.Check(ctx)
	if err != nil {
		return web.SSOProbeResult{}, err
	}
	return web.SSOProbeResult{
		Issuer:       metadata.Issuer,
		Scopes:       metadata.ScopesSupported,
		Claims:       metadata.ClaimsSupported,
		SupportsPKCE: metadata.SupportsPKCE(),
		EndSession:   metadata.EndSessionEndpoint != "",
	}, nil
}

// PutSecret stores the client secret on its own, which the wizard does as soon
// as the provider answers so the later steps need not carry it.
func (service *ssoService) PutSecret(ctx context.Context, secret string) error {
	return service.secrets.Put(ctx, secret)
}

// Save writes a provider configuration and its secret together. The secret
// goes in first: a configuration pointing at a provider Sable has no secret
// for cannot complete a sign-in, and failing before the config is written
// leaves the previous working setup in place.
func (service *ssoService) Save(ctx context.Context, settings config.OIDC, secret string) error {
	if err := settings.Validate(); err != nil {
		return err
	}
	if settings.Enabled {
		if err := service.secrets.Put(ctx, secret); err != nil {
			return err
		}
	} else if strings.TrimSpace(secret) != "" {
		if err := service.secrets.Put(ctx, secret); err != nil {
			return err
		}
	}
	if err := service.bindLegacyLinks(ctx, service.settings().Issuer, settings.Issuer); err != nil {
		return err
	}
	if err := service.config.Update(ctx, func(current *config.Config) error {
		current.OIDC = settings
		return nil
	}); err != nil {
		return fmt.Errorf("save single sign-on settings: %w", err)
	}
	return nil
}

// bindLegacyLinks holds links made before Sable kept issuers to the issuer
// they came from when the issuer changes from previous to next. The first
// sign-in would otherwise bind them to next, a different provider whose
// subjects are different people. With no previous issuer they get one that
// matches nothing. Moving the links afterwards still re-homes them.
func (service *ssoService) bindLegacyLinks(ctx context.Context, previous, next string) error {
	previous, next = oidc.NormalizeIssuer(previous), oidc.NormalizeIssuer(next)
	if service.links == nil || auth.SameIssuer(previous, next) {
		return nil
	}
	if previous == "" {
		previous = unknownIssuer
	}
	if _, err := service.links.BindUnboundIdentities(ctx, ssoProviderKey, previous); err != nil {
		return fmt.Errorf("hold single sign-on links to their issuer: %w", err)
	}
	return nil
}

// BindLegacyLinks records the configured issuer on links made before Sable
// kept one. It runs at startup, when every such link can only have come from
// the provider configured now.
func (service *ssoService) BindLegacyLinks(ctx context.Context) {
	issuer := oidc.NormalizeIssuer(service.settings().Issuer)
	if service.links == nil || issuer == "" {
		return
	}
	if bound, err := service.links.BindUnboundIdentities(ctx, ssoProviderKey, issuer); err != nil {
		service.logger.Warn("record the issuer on single sign-on links", "error", err)
	} else if bound > 0 {
		service.logger.Info("recorded the issuer on single sign-on links made before Sable kept one", "links", bound, "issuer", issuer)
	}
}

// StrandedLinks counts the accounts linked under an issuer other than the
// given one, which a sign-in through it would refuse.
func (service *ssoService) StrandedLinks(ctx context.Context, issuer string) (int, error) {
	if service.links == nil {
		return 0, nil
	}
	return service.links.IdentitiesUnderOtherIssuers(ctx, ssoProviderKey, oidc.NormalizeIssuer(issuer))
}

// MoveLinks re-homes every existing link onto the issuer, for a provider that
// moved to a new address. The issuer is normalized the way a verified token's
// is, since that is what later sign-ins compare against.
func (service *ssoService) MoveLinks(ctx context.Context, issuer string) (int, error) {
	if service.links == nil {
		return 0, nil
	}
	return service.links.MoveIdentitiesToIssuer(ctx, ssoProviderKey, oidc.NormalizeIssuer(issuer))
}

// SetEnabled turns single sign-on on or off and leaves every other setting as
// it is saved. Enabling still needs a stored client secret, as Save does.
func (service *ssoService) SetEnabled(ctx context.Context, enabled bool) error {
	settings := service.settings()
	settings.Enabled = enabled
	return service.Save(ctx, settings, "")
}

// Remove forgets the provider entirely, including its secret. Existing links
// are left in the database: an operator who reconnects the same provider gets
// their users back rather than a pile of duplicates, and an operator who does
// not can delete the accounts from the administration page.
func (service *ssoService) Remove(ctx context.Context) error {
	if err := service.config.Update(ctx, func(current *config.Config) error {
		current.OIDC = config.DefaultOIDC()
		return nil
	}); err != nil {
		return fmt.Errorf("remove single sign-on settings: %w", err)
	}
	if err := service.secrets.Forget(ctx); err != nil {
		service.logger.Warn("clear stored OIDC client secret", "error", err)
	}
	service.mutex.Lock()
	service.provider, service.builtFor, service.builtKey, service.buildErr = nil, config.OIDC{}, "", nil
	service.mutex.Unlock()
	return nil
}

// SignInOrigins reports where the sign-in button sends the browser, so the
// console can name the provider in that page's form-action policy. It reads
// configuration plus whatever discovery has already cached and never contacts
// the provider, because the sign-in page renders it on every request.
func (service *ssoService) SignInOrigins() []string {
	service.mutex.Lock()
	provider := service.provider
	service.mutex.Unlock()
	if provider != nil {
		return provider.SignInOrigins()
	}
	// No provider has been built yet, which is the ordinary state until
	// somebody signs in. The issuer is where every provider Sable has seen
	// authorizes, so it is enough to get the first sign-in moving.
	if origin, ok := oidc.OriginOf(service.settings().Issuer); ok {
		return []string{origin}
	}
	return nil
}
