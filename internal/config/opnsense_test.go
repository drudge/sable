package config

import (
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"
)

func TestOPNsenseLoadsAndNormalizes(t *testing.T) {
	loaded, err := decodeUniFi(t, `
[opnsense]
enabled = true
url = " https://firewall.lan/ "
sources = ["Reservations", "active"]
tls_insecure = true

[[opnsense.networks]]
id = "opt1"
name = "IoT"
zone = "IoT.Example.Net."
enabled = true
`)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	settings := loaded.OPNsense
	if settings.URL != "https://firewall.lan" {
		t.Fatalf("url = %q, want it trimmed", settings.URL)
	}
	if settings.Interval.Duration != 2*time.Minute || settings.RequestTimeout() != 30*time.Second {
		t.Fatalf("interval = %s, request timeout = %s", settings.Interval.Duration, settings.RequestTimeout())
	}
	if !settings.SyncsReservations() || !settings.SyncsActiveClients() || !settings.Runnable() {
		t.Fatalf("settings = %+v", settings)
	}
	network := settings.Networks[0]
	if network.Zone != "iot.example.net" || network.TTL != 300 || network.HostnameTemplate != "{{host}}.{{network}}.{{zone}}" {
		t.Fatalf("network = %+v", network)
	}
	if loaded.UniFi.Runnable() {
		t.Fatal("setting up OPNsense switched UniFi on")
	}
}

// A node that predates OPNsense rejects the section, so a configuration that
// never set it up writes none, and loading one leaves it empty.
func TestUnusedOPNsenseIsLeftOut(t *testing.T) {
	loaded, err := decodeUniFi(t, "")
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if loaded.OPNsense.Runnable() || loaded.OPNsense.Interval.Duration != 0 {
		t.Fatalf("OPNsense = %+v, want it untouched", loaded.OPNsense)
	}
	encoded, err := toml.Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "opnsense") {
		t.Fatalf("encoded configuration mentions OPNsense:\n%s", encoded)
	}
}

func TestOPNsenseValidationNamesItsSection(t *testing.T) {
	for _, testCase := range []struct{ name, body, want string }{
		{"enabled without a firewall", "\n[opnsense]\nenabled = true\nsources = [\"active\"]\n", "opnsense.url is required"},
		{"not a web address", "\n[opnsense]\nenabled = true\nsources = [\"active\"]\nurl = \"firewall\"\n", "opnsense.url must be an absolute http or https URL"},
		{"no sources", "\n[opnsense]\nenabled = true\nurl = \"https://firewall\"\n", "opnsense.sources must contain"},
		{"interval below the floor", "\n[opnsense]\nurl = \"https://firewall\"\ninterval = \"5s\"\n", "opnsense.interval must be at least"},
		{"duplicate network mapping", "\n[[opnsense.networks]]\nid = \"lan\"\nzone = \"a.example\"\n\n[[opnsense.networks]]\nid = \"lan\"\nzone = \"b.example\"\n", "duplicate opnsense network mapping"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := decodeUniFi(t, testCase.body)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("error = %v, want %q", err, testCase.want)
			}
		})
	}
}
