package app

import (
	"context"
	"log/slog"
	"reflect"
	"testing"

	"github.com/drudge/sable/internal/config"
)

// The console's on/off switch used to rebuild the settings from the status
// card, which dropped fetch_userinfo, the claims and avatar settings, and
// pinned the derived redirect URL as an override.
func TestSSOToggleKeepsEverySavedSetting(t *testing.T) {
	ctx := context.Background()
	initial := config.Defaults()
	initial.OIDC = config.DefaultOIDC()
	initial.OIDC.Enabled = true
	initial.OIDC.Issuer = "https://id.example.test"
	initial.OIDC.ClientID = "sable"
	initial.OIDC.FetchUserInfo = true
	initial.OIDC.EmailClaim = "mail"
	initial.OIDC.PictureClaim = "avatar"
	initial.OIDC.SyncAvatar = true
	initial.OIDC.RPInitiatedLogout = true
	manager := newTestConfigurationManager(t, initial)
	secrets := newTestOIDCSecrets()
	if err := secrets.Put(ctx, "client-secret"); err != nil {
		t.Fatal(err)
	}
	service := newSSOService(manager, secrets, nil, nil, slog.Default(), nil)
	want := manager.Current().Config.OIDC

	if err := service.SetEnabled(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := service.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	if got := manager.Current().Config.OIDC; !reflect.DeepEqual(got, want) {
		t.Fatalf("toggling changed the settings:\n got %#v\nwant %#v", got, want)
	}
}
