package oidc

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// A discovery document that names a javascript: or plain-HTTP end-session
// endpoint gets no logout redirect, because the browser would be sent there.
func TestInsecureEndSessionEndpointMeansNoLogout(t *testing.T) {
	for _, endpoint := range []string{"javascript:alert(document.cookie)", "http://idp.example.com/logout"} {
		provider := newFakeProvider(t)
		provider.endSession = endpoint
		party := provider.relyingParty(t, nil)
		if logout, supported := party.LogoutURL(context.Background(), ""); supported {
			t.Fatalf("end session %q gave logout URL %q", endpoint, logout)
		}
	}
	provider := newFakeProvider(t)
	if _, supported := provider.relyingParty(t, nil).LogoutURL(context.Background(), ""); !supported {
		t.Fatal("a loopback end-session endpoint was refused")
	}
}

type refusingTransport struct{ used bool }

var errRefusedByTest = errors.New("refused by the picture client")

func (transport *refusingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	transport.used = true
	return nil, errRefusedByTest
}

// The picture goes through PictureClient, not the client that talks to the
// provider itself.
func TestFetchPictureUsesThePictureClient(t *testing.T) {
	provider := newFakeProvider(t)
	transport := &refusingTransport{}
	party := provider.relyingParty(t, func(config *Config) {
		config.PictureClient = &http.Client{Transport: transport}
	})
	images := pictureServer(t, http.StatusOK, "image/png", pngOfSize(t, 8))
	if _, err := party.FetchPicture(context.Background(), images.URL+"/avatar.png"); !errors.Is(err, errRefusedByTest) {
		t.Fatalf("FetchPicture = %v; want the picture client's error", err)
	}
	if !transport.used {
		t.Fatal("the picture client was not used")
	}
}
