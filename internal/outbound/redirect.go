package outbound

import (
	"errors"
	"net/http"
)

// MaxRedirects is how many redirects an outbound request follows. Real
// services use one or two; anything past this is a loop or a trap.
const MaxRedirects = 5

var (
	errTooManyRedirects  = errors.New("stopped after too many redirects")
	errRedirectDowngrade = errors.New("refused a redirect from HTTPS to plain HTTP")
	errRedirectUserinfo  = errors.New("refused a redirect to a URL carrying credentials")
	errRedirectBody      = errors.New("refused to resend a request body to another host")
)

// redirectHeaders are the request headers that may follow a redirect to
// another host. Everything else is dropped there, because Sable's callers put
// credentials in headers net/http does not know are secret (UniFi's
// X-API-KEY, OVH's X-Ovh-*, an AWS session token), and net/http only strips
// Authorization and Cookie on its own.
var redirectHeaders = map[string]bool{
	"Accept":          true,
	"Accept-Encoding": true,
	"Accept-Language": true,
	"Content-Type":    true,
	"User-Agent":      true,
}

// CheckRedirect is the redirect policy every client Sable builds for outside
// services shares. It refuses a step from HTTPS down to HTTP, which would put
// the rest of the exchange in the clear, and a URL with embedded credentials.
// It never sends a Referer: some list URLs carry an API key in their path, and
// a Referer would hand that URL to whichever host the redirect named. A
// redirect to a different host also loses every header that could be a
// credential.
func CheckRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= MaxRedirects {
		return errTooManyRedirects
	}
	if request.URL.User != nil {
		return errRedirectUserinfo
	}
	for _, earlier := range via {
		if earlier.URL.Scheme == "https" && request.URL.Scheme != "https" {
			return errRedirectDowngrade
		}
	}
	request.Header.Del("Referer")
	if len(via) > 0 && request.URL.Host != via[0].URL.Host {
		// A 307 or 308 keeps the method and body, and a body can be the
		// secret itself: an OIDC client_secret, a Pushover token.
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			return errRedirectBody
		}
		for name := range request.Header {
			if !redirectHeaders[http.CanonicalHeaderKey(name)] {
				request.Header.Del(name)
			}
		}
	}
	return nil
}
