package outbound

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func redirectingClient(server *httptest.Server) *http.Client {
	return &http.Client{Transport: server.Client().Transport, CheckRedirect: CheckRedirect}
}

// A list URL can carry an API key in its path. Following a redirect to
// another host must not hand that URL over as a Referer, nor carry the
// credential headers net/http does not know about.
func TestCheckRedirectStripsSecretsOnTheWayToAnotherHost(t *testing.T) {
	var seen http.Header
	target := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seen = request.Header.Clone()
	}))
	defer target.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, target.URL+"/elsewhere", http.StatusFound)
	}))
	defer origin.Close()

	request, _ := http.NewRequest(http.MethodGet, origin.URL+"/v2/files/exports/SECRET-KEY/hostfile.txt", nil)
	request.Header.Set("User-Agent", "sable-test")
	request.Header.Set("X-API-KEY", "unifi-key")
	request.Header.Set("X-Ovh-Consumer", "ovh-key")
	response, err := redirectingClient(origin).Do(request)
	if err != nil {
		t.Fatalf("redirect: %v", err)
	}
	response.Body.Close()
	if referer := seen.Get("Referer"); referer != "" {
		t.Errorf("Referer = %q; the key in the first URL went to the next host", referer)
	}
	for _, name := range []string{"X-API-KEY", "X-Ovh-Consumer"} {
		if value := seen.Get(name); value != "" {
			t.Errorf("%s = %q reached another host", name, value)
		}
	}
	if seen.Get("User-Agent") != "sable-test" {
		t.Errorf("User-Agent = %q, want it kept", seen.Get("User-Agent"))
	}
}

// The same host keeps its headers: a redirect within a controller is how
// some of them move between API versions.
func TestCheckRedirectKeepsHeadersOnTheSameHost(t *testing.T) {
	var key, referer string
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/old" {
			http.Redirect(writer, request, "/new", http.StatusFound)
			return
		}
		key, referer = request.Header.Get("X-API-KEY"), request.Header.Get("Referer")
	}))
	defer server.Close()
	request, _ := http.NewRequest(http.MethodGet, server.URL+"/old", nil)
	request.Header.Set("X-API-KEY", "unifi-key")
	response, err := redirectingClient(server).Do(request)
	if err != nil {
		t.Fatalf("redirect: %v", err)
	}
	response.Body.Close()
	if key != "unifi-key" || referer != "" {
		t.Fatalf("same-host redirect: key %q, referer %q; want the key kept and no referer", key, referer)
	}
}

func TestCheckRedirectRefusesADowngradeToHTTP(t *testing.T) {
	reached := false
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, plain.URL, http.StatusFound)
	}))
	defer secure.Close()
	_, err := redirectingClient(secure).Get(secure.URL)
	if !errors.Is(err, errRedirectDowngrade) || reached {
		t.Fatalf("downgrade = %v (reached %v), want %v", err, reached, errRedirectDowngrade)
	}
}

func TestCheckRedirectRefusesCredentialsAndLoops(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/userinfo" {
			http.Redirect(writer, request, "https://user:pass@"+request.Host+"/", http.StatusFound)
			return
		}
		http.Redirect(writer, request, "/loop", http.StatusFound)
	}))
	defer server.Close()
	client := redirectingClient(server)
	if _, err := client.Get(server.URL + "/userinfo"); !errors.Is(err, errRedirectUserinfo) {
		t.Fatalf("userinfo redirect = %v, want %v", err, errRedirectUserinfo)
	}
	if _, err := client.Get(server.URL + "/loop"); !errors.Is(err, errTooManyRedirects) {
		t.Fatalf("loop = %v, want %v", err, errTooManyRedirects)
	}
}

func TestHTTPClientUsesTheRedirectPolicy(t *testing.T) {
	if HTTPClient(nil, 0, Anywhere).CheckRedirect == nil {
		t.Fatal("HTTPClient follows redirects with net/http's default policy")
	}
}

// Gemini's third review: a 307 or 308 keeps the method and body, and net/http
// resends the body to whatever host the redirect names. For an OIDC token
// request that body holds the client secret.
func TestCheckRedirectRefusesToResendABodyToAnotherHost(t *testing.T) {
	var body string
	target := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		contents, _ := io.ReadAll(request.Body)
		body = string(contents)
	}))
	defer target.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, target.URL+"/token", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	response, err := redirectingClient(origin).Post(origin.URL+"/token", "application/x-www-form-urlencoded",
		strings.NewReader("client_secret=SECRET"))
	if err == nil {
		response.Body.Close()
	}
	if !errors.Is(err, errRedirectBody) || body != "" {
		t.Fatalf("err = %v, body at the other host = %q; want the redirect refused", err, body)
	}
}
