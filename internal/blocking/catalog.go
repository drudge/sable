package blocking

import (
	"net/url"
	"strings"
)

// HageziProURL is shared by the catalog and the migration of retired subscriptions.
const HageziProURL = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt"

// URLhausURL is the malware-filter mirror of URLhaus's online malware hosts.
// abuse.ch retired its keyless downloads on 2026-10-21, so the hostfile it
// replaces answers 410 Gone.
const URLhausURL = "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt"

// AbuseCHKeyPlaceholder stands in for the operator's abuse.ch Auth-Key in a
// saved list URL. The updater fills it in at download time, so the key stays
// in the vault and never reaches sable.toml, the console, or the logs.
const AbuseCHKeyPlaceholder = "{abusech_auth_key}"

// URLhausKeyedURL is URLhaus's own hostfile, served to holders of an abuse.ch
// Auth-Key.
const URLhausKeyedURL = "https://urlhaus-api.abuse.ch/v2/files/exports/" + AbuseCHKeyPlaceholder + "/hostfile.txt"

// abuseCHKeyHost is the only host the abuse.ch Auth-Key is ever sent to.
const abuseCHKeyHost = "urlhaus-api.abuse.ch"

// NeedsAbuseCHKey reports whether a list URL downloads only with an abuse.ch
// Auth-Key.
func NeedsAbuseCHKey(url string) bool { return strings.Contains(url, AbuseCHKeyPlaceholder) }

// AbuseCHKeyAllowed reports whether a list URL may have the Auth-Key filled in:
// HTTPS to abuse.ch's own API host, on the default port, with no credentials.
// Anyone who can add a block list could otherwise point the placeholder at a
// server of their own and read the vaulted key out of the request.
func AbuseCHKeyAllowed(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return parsed.Scheme == "https" && parsed.User == nil && strings.EqualFold(parsed.Host, abuseCHKeyHost)
}

// RetiredURLs maps subscriptions whose upstream went away to the catalog
// entry that replaces them, so saved configurations keep refreshing.
var RetiredURLs = map[string]string{
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/pro.txt": HageziProURL,
	"https://urlhaus.abuse.ch/downloads/hostfile/":                               URLhausURL,
}
