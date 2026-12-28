package app

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/drudge/sable/internal/unifi"
	"github.com/drudge/sable/internal/zone"
)

const (
	bothClientsConnected = `{"meta":{"rc":"ok"},"data":[
		{"mac":"aa:bb:cc:00:00:01","name":"NAS","ip":"192.168.1.10","use_fixedip":true,"fixed_ip":"192.168.1.10","network_id":"net-lan","ipv6_addresses":["2001:db8:0:1::10"]},
		{"mac":"aa:bb:cc:00:00:02","name":"Phone","ip":"192.168.1.50","network_id":"net-lan","ipv6_addresses":["2001:db8:0:1::50"]}
	]}`
	noClientsConnected = `{"meta":{"rc":"ok"},"data":[]}`
	reverseIPv6Zone    = "1.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
)

// controllerSync runs the real UniFi client against a stand-in controller with
// one reserved host and one lease, both dual-stack. The connected-client list
// and the clock are the test's to change between syncs.
type controllerSync struct {
	*unifiSyncer
	editor *stubZoneEditor

	mu     sync.Mutex
	status int
	body   string
}

func newControllerSync(t *testing.T) *controllerSync {
	t.Helper()
	fixture := &controllerSync{editor: &stubZoneEditor{}}
	serve := func(body string) http.HandlerFunc {
		return func(writer http.ResponseWriter, _ *http.Request) { _, _ = writer.Write([]byte(body)) }
	}
	mux := http.NewServeMux()
	mux.Handle("GET /proxy/network/api/s/default/rest/networkconf", serve(`{"meta":{"rc":"ok"},"data":[{"_id":"net-lan","name":"Default","ip_subnet":"192.168.1.1/24"}]}`))
	mux.Handle("GET /proxy/network/api/s/default/rest/user", serve(`{"meta":{"rc":"ok"},"data":[{"mac":"aa:bb:cc:00:00:01","name":"NAS","fixed_ip":"192.168.1.10","use_fixedip":true,"network_id":"net-lan"}]}`))
	mux.HandleFunc("GET /proxy/network/api/s/default/stat/sta", func(writer http.ResponseWriter, _ *http.Request) {
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		writer.WriteHeader(fixture.status)
		_, _ = writer.Write([]byte(fixture.body))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	settings := testSettings(mapping("net-lan", "Default", "clients.example.net"))
	settings.ControllerURL = server.URL
	fixture.unifiSyncer = newTestSyncer(t, settings, fixture.editor, nil)
	fixture.newReader = func(options unifi.Options) (routerInventoryReader, error) { return unifi.New(options) }
	return fixture
}

// sync runs one synchronization after the given time, with stat/sta answering
// as told, and returns the zones it left.
func (fixture *controllerSync) sync(t *testing.T, after time.Duration, status int, body string) []zone.Zone {
	t.Helper()
	fixture.mu.Lock()
	fixture.status, fixture.body = status, body
	fixture.mu.Unlock()
	fixture.now = func() time.Time { return syncTestTime.Add(after) }
	fixture.runOnce(t.Context())
	return fixture.editor.Current().Zones
}

// connect runs the first sync, with both clients connected, and checks that it
// published their A and IPv6 PTR records.
func (fixture *controllerSync) connect(t *testing.T) []zone.Zone {
	t.Helper()
	zones := fixture.sync(t, 0, http.StatusOK, bothClientsConnected)
	if status := fixture.Status(); status.LastError != "" {
		t.Fatalf("first sync reported %q", status.LastError)
	}
	forward, reverse := fixture.editor.zone(t, "clients.example.net"), fixture.editor.zone(t, reverseIPv6Zone)
	recordValue(t, forward, "nas.default", "A")
	recordValue(t, forward, "phone.default", "A")
	recordValue(t, reverse, "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0", "PTR")
	recordValue(t, reverse, "0.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0", "PTR")
	return zones
}

func TestUniFiSyncKeepsZonesThroughAShortDropout(t *testing.T) {
	t.Parallel()

	fixture := newControllerSync(t)
	before := fixture.connect(t)
	for _, step := range []struct {
		name  string
		after time.Duration
		body  string
	}{
		{"both clients gone", 2 * time.Minute, noClientsConnected},
		{"both clients back", 4 * time.Minute, bothClientsConnected},
	} {
		// The records include each zone's SOA, so an equal set means no
		// serial moved either.
		if after := fixture.sync(t, step.after, http.StatusOK, step.body); !reflect.DeepEqual(before, after) {
			t.Fatalf("%s: zones changed:\n%+v\n%+v", step.name, before, after)
		}
		if status := fixture.Status(); status.LastError != "" {
			t.Fatalf("%s: sync reported %q", step.name, status.LastError)
		}
	}
}

func TestUniFiSyncKeepsZonesWhenAClientReadFails(t *testing.T) {
	t.Parallel()

	for _, failure := range []struct {
		name   string
		status int
		body   string
	}{
		{"server error", http.StatusInternalServerError, noClientsConnected},
		{"truncated", http.StatusOK, bothClientsConnected[:len(bothClientsConnected)/2]},
		{"error envelope", http.StatusOK, `{"meta":{"rc":"error","msg":"api.err.ServerBusy"},"data":[]}`},
		{"missing data", http.StatusOK, `{"meta":{"rc":"ok"}}`},
		{"null data", http.StatusOK, `{"meta":{"rc":"ok"},"data":null}`},
	} {
		t.Run(failure.name, func(t *testing.T) {
			t.Parallel()
			fixture := newControllerSync(t)
			before := fixture.connect(t)
			// Past the grace period, only the failed read itself keeps the
			// records.
			for _, after := range []time.Duration{2 * time.Minute, time.Hour} {
				if zones := fixture.sync(t, after, failure.status, failure.body); !reflect.DeepEqual(before, zones) {
					t.Fatalf("after %v: zones changed:\n%+v\n%+v", after, before, zones)
				}
				if fixture.Status().LastError == "" {
					t.Fatalf("after %v: the failed read was not reported", after)
				}
			}
		})
	}
}
