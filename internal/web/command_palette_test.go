package web

import (
	"context"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/drudge/sable/internal/auth"
	clusterstate "github.com/drudge/sable/internal/cluster"
	"github.com/drudge/sable/internal/config"
	"github.com/drudge/sable/internal/web/pages"
	"github.com/drudge/sable/internal/zone"
)

func TestCommandPaletteEntitiesRespectZoneGrantsAndIncludeIntegrations(t *testing.T) {
	t.Parallel()

	server := &Server{
		securityEnabled: true,
		zones: testZones{snapshot: zone.Snapshot{Zones: []zone.Zone{
			{ID: "zone-allowed", Name: "penree.net", Type: "primary", Revision: 3},
			{ID: "zone-hidden", Name: "secret.internal", Type: "secondary", Revision: 2},
		}}},
	}
	configuration := config.Defaults()
	configuration.DynamicDNS.Publishers = []config.DynamicDNSPublisher{{
		Provider: "cloudflare",
		Records:  []config.DynamicDNSRecord{{Zone: "penree.net", Name: "home", IPv4: true, TTL: 300}},
	}}
	configuration.UniFi.ControllerURL = "https://unifi.example.test"
	configuration.UniFi.Site = "default"
	configuration.UniFi.Networks = []config.RouterNetwork{{ID: "network-1", Name: "Corporate LAN", Zone: "penree.net"}}
	configuration.OIDC.Enabled = true
	configuration.OIDC.DisplayName = "Vandelay SSO"
	configuration.OIDC.Issuer = "https://login.example.test"
	request := httptest.NewRequest("GET", "/", nil)
	request = request.WithContext(context.WithValue(request.Context(), principalContextKey{}, auth.Principal{
		Surface: auth.SurfaceWeb,
		Grants: []auth.Grant{{
			Permission: auth.PermissionZonesRead, Surface: auth.SurfaceWeb,
			ResourceType: auth.ResourceZone, ResourceID: "zone-allowed",
		}, {Permission: auth.PermissionUsersWrite, Surface: auth.SurfaceWeb}},
	}))

	entities := server.commandPaletteEntities(request, config.Snapshot{Config: configuration}, pages.DashboardView{CanZones: true, CanSettings: true, CanWriteSettings: true})
	byLabel := make(map[string]pages.CommandEntityView, len(entities))
	for _, entity := range entities {
		byLabel[entity.Label] = entity
	}
	if _, found := byLabel["secret.internal"]; found {
		t.Fatal("command palette exposed a zone outside the principal's resource grant")
	}
	if entity, found := byLabel["penree.net"]; !found || entity.Href != "/zones/penree.net" || entity.Kind != "Zone" {
		t.Fatalf("allowed zone entity = %+v, found=%v", entity, found)
	}
	if entity, found := byLabel["Search in penree.net"]; !found || entity.Route != "/zones/penree.net" || entity.Focus != "[data-record-search]" || entity.SearchPrompt != "Search records in penree.net…" {
		t.Fatalf("zone search entity = %+v, found=%v", entity, found)
	}
	if entity, found := byLabel["View history for penree.net"]; !found || entity.Route != "/zones/penree.net" || entity.Dialog != "zone-history-dialog" || entity.Kind != "Action" {
		t.Fatalf("zone history entity = %+v, found=%v", entity, found)
	}
	if _, found := byLabel["View history for secret.internal"]; found {
		t.Fatal("command palette exposed zone history outside the principal's resource grant")
	}
	if _, found := byLabel["Corporate LAN"]; found {
		t.Fatal("command palette included an individual UniFi network")
	}
	if entity, found := byLabel["Edit UniFi Setup"]; !found || entity.Href != "/integrations?setup=unifi" {
		t.Fatalf("UniFi setup entity = %+v, found=%v", entity, found)
	}
	if entity, found := byLabel["Edit SSO Setup"]; !found || entity.Href != "/integrations?setup=sso" {
		t.Fatalf("SSO setup entity = %+v, found=%v", entity, found)
	}
	if entity, found := byLabel["Edit Dynamic DNS Setup"]; !found || entity.Href != "/integrations?setup=dynamic-dns" || entity.Kind != "Integration" {
		t.Fatalf("Dynamic DNS setup entity = %+v, found=%v", entity, found)
	}
}

func TestCommandPaletteClusterQuickActionFollowsLocalState(t *testing.T) {
	t.Parallel()

	clusterService, err := clusterstate.Open(clusterstate.Options{
		DataDirectory: t.TempDir(), NodeName: "dns-1", AdvertiseURL: "https://dns-1.example.test:5443",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := clusterService.Close(context.Background()); err != nil {
			t.Errorf("close cluster service: %v", err)
		}
	})
	server := &Server{cluster: clusterService}
	request := httptest.NewRequest("GET", "/", nil)
	snapshot := config.Snapshot{Config: config.Defaults()}
	view := pages.DashboardView{CanCluster: true, CanWriteCluster: true}
	hasCommand := func(entities []pages.CommandEntityView, id string) bool {
		for _, entity := range entities {
			if entity.ID == id {
				return true
			}
		}
		return false
	}

	standalone := server.commandPaletteEntities(request, snapshot, view)
	if !hasCommand(standalone, "command-action-initialize-cluster") || hasCommand(standalone, "command-action-configure-node") || hasCommand(standalone, "command-action-add-replica") {
		t.Fatalf("standalone cluster commands = %+v", standalone)
	}
	if err := clusterService.Initialize(context.Background(), "cluster.example.test", []string{"192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	primary := server.commandPaletteEntities(request, snapshot, view)
	if !hasCommand(primary, "command-action-configure-node") || !hasCommand(primary, "command-action-add-replica") || hasCommand(primary, "command-action-initialize-cluster") {
		t.Fatalf("primary cluster commands = %+v", primary)
	}

	view.CanWriteCluster = false
	readOnly := server.commandPaletteEntities(request, snapshot, view)
	if hasCommand(readOnly, "command-action-configure-node") || hasCommand(readOnly, "command-action-add-replica") || hasCommand(readOnly, "command-action-initialize-cluster") {
		t.Fatalf("read-only cluster commands = %+v", readOnly)
	}
}

// refTestZones offers the manager's copy-free read, which turns on the
// palette cache.
type refTestZones struct {
	snapshot zone.Snapshot
}

func (zones *refTestZones) Current() zone.Snapshot    { return zones.snapshot }
func (zones *refTestZones) CurrentRef() zone.Snapshot { return zones.snapshot }

func TestCommandPaletteZonesRebuildOnlyForANewRevision(t *testing.T) {
	t.Parallel()
	zones := &refTestZones{snapshot: zone.Snapshot{Revision: 1, Zones: []zone.Zone{{ID: "b", Name: "b.test", Type: "primary"}, {ID: "a", Name: "a.test", Type: "primary"}}}}
	server := &Server{zones: zones}
	names := func() []string {
		var labels []string
		for _, entry := range server.commandZoneEntries() {
			labels = append(labels, entry.commands[0].Label)
		}
		return labels
	}
	if got := names(); !slices.Equal(got, []string{"a.test", "b.test"}) {
		t.Fatalf("palette zones = %v", got)
	}
	zones.snapshot.Zones = append(zones.snapshot.Zones, zone.Zone{ID: "c", Name: "c.test", Type: "primary"})
	if got := names(); len(got) != 2 {
		t.Fatalf("palette rebuilt without a new revision: %v", got)
	}
	zones.snapshot.Revision = 2
	if got := names(); !slices.Equal(got, []string{"a.test", "b.test", "c.test"}) {
		t.Fatalf("palette after a new revision = %v", got)
	}
}
