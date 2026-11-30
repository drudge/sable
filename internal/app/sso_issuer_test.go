package app

import (
	"context"
	"testing"
)

type recordingLinks struct{ bound []string }

func (links *recordingLinks) IdentitiesUnderOtherIssuers(context.Context, string, string) (int, error) {
	return 0, nil
}

func (links *recordingLinks) MoveIdentitiesToIssuer(context.Context, string, string) (int, error) {
	return 0, nil
}

func (links *recordingLinks) BindUnboundIdentities(_ context.Context, _ string, issuer string) (int, error) {
	links.bound = append(links.bound, issuer)
	return 1, nil
}

// Gemini's third review: links made before Sable kept issuers bound to the
// first issuer that signed them in, a new provider's included. A change of
// issuer holds them to the previous one first, or to none when there was no
// previous one.
func TestIssuerChangeHoldsLegacyLinksToThePreviousIssuer(t *testing.T) {
	links := &recordingLinks{}
	service := &ssoService{links: links}
	for _, step := range []struct{ previous, next, want string }{
		{"https://id.example.com/", "https://id.example.com", ""},
		{"https://id.example.com/", "https://sso.example.org", "https://id.example.com"},
		{"", "https://sso.example.org", unknownIssuer},
	} {
		links.bound = nil
		if err := service.bindLegacyLinks(context.Background(), step.previous, step.next); err != nil {
			t.Fatal(err)
		}
		if step.want == "" && len(links.bound) != 0 || step.want != "" && (len(links.bound) != 1 || links.bound[0] != step.want) {
			t.Fatalf("%q -> %q bound %v; want %q", step.previous, step.next, links.bound, step.want)
		}
	}
}
